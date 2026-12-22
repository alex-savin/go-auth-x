// Package scim is a SCIM 2.0 provisioning server (Users + Groups) over an authx.DirectoryStore, so
// an upstream IdP (Okta, Entra/Azure AD, JumpCloud) can push and deprovision users and groups. It
// implements create / read / list / PATCH / PUT / delete, deprovision via PATCH active=false,
// filtered list (eq/ne/co/sw/ew/pr with and/or/not/parens composition), sorting (sortBy/sortOrder),
// ETags with If-Match / If-None-Match, the /Bulk endpoint, bearer-token auth, and the discovery
// endpoints. Filtering covers eq/ne/co/sw/ew/gt/ge/lt/le/pr with and/or/not composition, parentheses,
// and valuePath (emails[type eq "work"]). Mount it with StripPrefix:
//
//	mux.Handle("/scim/v2/", http.StripPrefix("/scim/v2", scim.NewServer(dir, auth).Handler()))
package scim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"time"

	authx "github.com/alex-savin/go-auth-x"
)

// maxBodyBytes caps a SCIM request body to defend against memory-exhaustion from an unbounded read.
const maxBodyBytes = 1 << 20 // 1 MiB (matches the advertised bulk maxPayloadSize)

// readBody reads at most maxBodyBytes of the request body.
func readBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	return io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
}

// scimInternal logs the real error and returns a generic 500, so internal (e.g. GORM) error strings
// never leak to the SCIM client.
func (s *Server) scimInternal(w http.ResponseWriter, context string, err error) {
	s.log().Error("scim: "+context, "error", err)
	scimError(w, http.StatusInternalServerError, "internal error")
}

// activeWithDefault reads the optional SCIM `active` field, defaulting to true when it is ABSENT
// (RFC 7644 — a create/replace that omits active must not disable the account).
func activeWithDefault(raw []byte) bool {
	active, _ := activeField(raw)
	return active
}

// activeField reads the optional SCIM `active` field: its value (true when absent) and whether the
// request stated it.
func activeField(raw []byte) (active, stated bool) {
	var probe struct {
		Active *bool `json:"active"`
	}
	_ = json.Unmarshal(raw, &probe)
	return probe.Active == nil || *probe.Active, probe.Active != nil
}

// provisioned reports whether SCIM provisioned u (its subject is in SCIM's namespace). Whether an
// account may sign in is SCIM's to say only for those: a local password account, an OIDC or social
// sign-in — the owner — is deactivated and reactivated by an operator, not by whoever holds a
// provisioning token.
//
// A directory where "inactive" means something narrower says so (membershipDirectory): an org's view
// deprovisions by removing the user from the org, which is the org's to do for any of its members.
func (s *Server) provisioned(u *authx.AuthUser) bool {
	if md, ok := s.dir.(membershipDirectory); ok && md.DeactivationRemovesMembership() {
		return true
	}
	return strings.HasPrefix(u.Sub, "scim:")
}

// membershipDirectory is a directory whose SetUserDisabled removes a user from what the directory
// scopes to (authx.NewOrgScopedDirectory's view of one org) instead of disabling the account.
type membershipDirectory interface {
	DeactivationRemovesMembership() bool
}

const notProvisioned = "an account not provisioned by SCIM can't be activated or deactivated here"

const (
	schemaUser         = "urn:ietf:params:scim:schemas:core:2.0:User"
	schemaGroup        = "urn:ietf:params:scim:schemas:core:2.0:Group"
	schemaList         = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	schemaErr          = "urn:ietf:params:scim:api:messages:2.0:Error"
	schemaBulkResponse = "urn:ietf:params:scim:api:messages:2.0:BulkResponse"
	maxBulkOperations  = 100
)

// Server is a SCIM 2.0 endpoint set backed by a directory.
type Server struct {
	dir     authx.DirectoryStore
	auth    func(token string) bool // validates the bearer token (e.g. authn.ValidateAPIKey)
	mux     *http.ServeMux          // the (unauthenticated) route table; /Bulk dispatches sub-requests here
	baseURL string                  // externally-visible SCIM root, for Location / meta.location
	logger  *slog.Logger            // internal errors + incomplete membership writes; nil = slog.Default()
}

// SetLogger routes the server's internal errors (logged instead of leaked to the client) and
// incomplete group-membership writes to l. Nil = slog.Default(), resolved at log time.
func (s *Server) SetLogger(l *slog.Logger) { s.logger = l }

func (s *Server) log() *slog.Logger {
	if s.logger == nil {
		return slog.Default()
	}
	return s.logger
}

// SetBaseURL sets the externally-visible SCIM root (e.g. "https://app.example.com/scim/v2") used to
// build the resource Location header + meta.location (RFC 7644 §3.1/§3.3). Optional — when unset,
// those fields are omitted.
func (s *Server) SetBaseURL(u string) { s.baseURL = strings.TrimRight(u, "/") }

// loc builds a resource URL, or "" when no base URL is configured.
func (s *Server) loc(kind, id string) string {
	if s.baseURL == "" {
		return ""
	}
	return s.baseURL + "/" + kind + "/" + id
}

// NewServer builds a SCIM server. auth validates the bearer token on every request; pass a
// scope-checking closure so only keys granted the "scim" scope may provision:
//
//	func(t string) bool { return authn.ValidateAPIKeyScope(t, "scim") }
//
// (Prefer this over the scopeless ValidateAPIKey, which would admit any valid key regardless of scope.)
func NewServer(dir authx.DirectoryStore, auth func(token string) bool) *Server {
	s := &Server{dir: dir, auth: auth}
	s.mux = s.routes()
	return s
}

// Handler returns the SCIM routes (mount under /scim/v2 with http.StripPrefix).
func (s *Server) Handler() http.Handler { return s.authMiddleware(s.mux) }

func (s *Server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ServiceProviderConfig", s.serviceProviderConfig)
	mux.HandleFunc("GET /ResourceTypes", s.resourceTypes)
	mux.HandleFunc("GET /Schemas", s.schemasEndpoint)
	mux.HandleFunc("GET /Schemas/{id}", s.schemaByID)
	mux.HandleFunc("GET /Users", s.listUsers)
	mux.HandleFunc("POST /Users", s.createUser)
	mux.HandleFunc("GET /Users/{id}", s.getUser)
	mux.HandleFunc("PUT /Users/{id}", s.putUser)
	mux.HandleFunc("PATCH /Users/{id}", s.patchUser)
	mux.HandleFunc("DELETE /Users/{id}", s.deleteUser)
	mux.HandleFunc("GET /Groups", s.listGroups)
	mux.HandleFunc("POST /Groups", s.createGroup)
	mux.HandleFunc("GET /Groups/{id}", s.getGroup)
	mux.HandleFunc("PUT /Groups/{id}", s.putGroup)
	mux.HandleFunc("PATCH /Groups/{id}", s.patchGroup)
	mux.HandleFunc("DELETE /Groups/{id}", s.deleteGroup)
	mux.HandleFunc("POST /Bulk", s.bulk)
	return mux
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A Bearer token and not an empty one, before the validator sees it: a validator that compares
		// against a configured secret must not be handed "" (an unset secret) or another scheme's value.
		tok, isBearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if tok = strings.TrimSpace(tok); s.auth == nil || !isBearer || tok == "" || !s.auth(tok) {
			scimError(w, http.StatusUnauthorized, "invalid or missing bearer token")
			return
		}
		// Cap every request body so an unbounded JSON payload can't exhaust memory.
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}

// --- JSON shapes ---

type scimName struct {
	Formatted  string `json:"formatted,omitempty"`
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
}

type scimEmail struct {
	Value   string `json:"value"`
	Primary bool   `json:"primary,omitempty"`
}

type scimMeta struct {
	ResourceType string `json:"resourceType"`
	Created      string `json:"created,omitempty"`      // RFC3339; omitted if the store has no timestamp
	LastModified string `json:"lastModified,omitempty"` // RFC3339
	Location     string `json:"location,omitempty"`
	Version      string `json:"version,omitempty"` // strong ETag
}

// scimTime formats a timestamp as SCIM/RFC3339 (UTC); a zero time yields "" (omitted via omitempty).
func scimTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// lastModified is UpdatedAt when set, else the creation time (a never-updated resource).
func lastModified(created, updated time.Time) time.Time {
	if updated.IsZero() {
		return created
	}
	return updated
}

type scimUser struct {
	Schemas  []string    `json:"schemas"`
	ID       string      `json:"id"`
	UserName string      `json:"userName"`
	Name     *scimName   `json:"name,omitempty"`
	Emails   []scimEmail `json:"emails,omitempty"`
	Active   bool        `json:"active"`
	Meta     scimMeta    `json:"meta"`
}

type scimMember struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
}

type scimGroup struct {
	Schemas     []string     `json:"schemas"`
	ID          string       `json:"id"`
	DisplayName string       `json:"displayName"`
	Members     []scimMember `json:"members,omitempty"`
	Meta        scimMeta     `json:"meta"`
}

type patchOp struct {
	Operations []struct {
		Op    string          `json:"op"`
		Path  string          `json:"path"`
		Value json.RawMessage `json:"value"`
	} `json:"Operations"`
}

// --- helpers ---

func writeSCIM(w http.ResponseWriter, code int, obj any) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(obj)
}

func scimError(w http.ResponseWriter, code int, detail string) {
	writeSCIM(w, code, map[string]any{"schemas": []string{schemaErr}, "status": strconv.Itoa(code), "detail": detail})
}

// scimErrorType is scimError with a SCIM "scimType" (e.g. "invalidFilter").
func scimErrorType(w http.ResponseWriter, code int, scimType, detail string) {
	writeSCIM(w, code, map[string]any{"schemas": []string{schemaErr}, "scimType": scimType, "status": strconv.Itoa(code), "detail": detail})
}

// listEnvelope wraps a page of resources in a SCIM ListResponse (RFC 7644 §3.4.2). totalResults is
// the full match count (before paging); startIndex is the 1-based index of the first returned item.
func listEnvelope[T any](resources []T, totalResults, startIndex int) map[string]any {
	return map[string]any{
		"schemas": []string{schemaList}, "totalResults": totalResults,
		"startIndex": startIndex, "itemsPerPage": len(resources), "Resources": resources,
	}
}

// maxResults is the most resources one list response holds, as advertised in /ServiceProviderConfig.
// totalResults still tells the client how many there are, and startIndex gets it the next page.
const maxResults = 200

// parsePaging reads SCIM startIndex/count (RFC 7644 §3.4.2.4). startIndex is 1-based (min 1,
// default 1). An absent or unreadable count means maxResults, which is also the most a client gets
// (the RFC lets a server return fewer than asked); a negative one means 0 (count=0 is a valid "how
// many match?" query that returns totalResults with an empty page).
func parsePaging(startIndexRaw, countRaw string) (startIndex, count int) {
	startIndex = 1
	if n, err := strconv.Atoi(startIndexRaw); err == nil && n > 1 {
		startIndex = n
	}
	count = maxResults
	if countRaw != "" {
		if n, err := strconv.Atoi(countRaw); err == nil {
			count = min(max(n, 0), maxResults)
		}
	}
	return
}

// paginate applies startIndex/count to a filtered+sorted slice, returning the page and the
// effective 1-based start index.
func paginate[T any](all []T, startIndex, count int) ([]T, int) {
	if startIndex < 1 {
		startIndex = 1
	}
	lo := min(startIndex-1, len(all))
	rest := all[lo:]
	if count > len(rest) {
		return rest, startIndex
	}
	return rest[:count], startIndex
}

func (s *Server) toSCIMUser(u *authx.AuthUser) scimUser {
	id := u.ID
	return scimUser{
		Schemas: []string{schemaUser}, ID: id, UserName: u.Email,
		Name:   &scimName{Formatted: u.Name},
		Emails: []scimEmail{{Value: u.Email, Primary: true}},
		Active: !u.Disabled, Meta: scimMeta{
			ResourceType: "User", Created: scimTime(u.CreatedAt),
			LastModified: scimTime(lastModified(u.CreatedAt, u.UpdatedAt)),
			Location:     s.loc("Users", id), Version: userVersion(u),
		},
	}
}

func (s *Server) toSCIMGroup(g authx.Group, members []authx.AuthUser) scimGroup {
	id := g.ID
	ms := make([]scimMember, 0, len(members))
	for _, m := range members {
		ms = append(ms, scimMember{Value: m.ID, Display: m.Email})
	}
	return scimGroup{Schemas: []string{schemaGroup}, ID: id, DisplayName: g.Name, Members: ms, Meta: scimMeta{
		ResourceType: "Group", Created: scimTime(g.CreatedAt),
		LastModified: scimTime(lastModified(g.CreatedAt, g.UpdatedAt)),
		Location:     s.loc("Groups", id), Version: groupVersion(g, members),
	}}
}

// pathID returns the opaque {id} path segment verbatim — the store owns its key format, and the
// SCIM server never parses it (empty is simply a not-found lookup).
func pathID(r *http.Request) string { return r.PathValue("id") }

// --- Users ---

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.dir.ListUsers()
	if err != nil {
		s.scimInternal(w, "listUsers", err)
		return
	}
	// Filtering: boolean-composed (and / or / not / parens) over eq/ne/co/sw/ew/pr on userName,
	// emails, externalId (→ email), active, and id. Plus sortBy / sortOrder.
	q := r.URL.Query()
	if f := q.Get("filter"); f != "" {
		p, ferr := compileFilter(f)
		if ferr != nil {
			scimErrorType(w, http.StatusBadRequest, "invalidFilter", "invalid filter: "+ferr.Error())
			return
		}
		filtered := users[:0]
		for i := range users {
			if p(userResource(&users[i])) {
				filtered = append(filtered, users[i])
			}
		}
		users = filtered
	}
	sortUsers(users, q.Get("sortBy"), q.Get("sortOrder"))
	total := len(users)
	si, cnt := parsePaging(q.Get("startIndex"), q.Get("count"))
	pageUsers, start := paginate(users, si, cnt)
	resources := make([]scimUser, 0, len(pageUsers))
	for i := range pageUsers {
		resources = append(resources, s.toSCIMUser(&pageUsers[i]))
	}
	writeSCIM(w, http.StatusOK, listEnvelope(resources, total, start))
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	raw, rerr := readBody(w, r)
	var in scimUser
	if rerr != nil || json.Unmarshal(raw, &in) != nil || in.UserName == "" {
		scimError(w, http.StatusBadRequest, "userName required")
		return
	}
	email := in.UserName
	if len(in.Emails) > 0 && in.Emails[0].Value != "" {
		email = in.Emails[0].Value
	}
	name := in.UserName
	if in.Name != nil && in.Name.Formatted != "" {
		name = in.Name.Formatted
	}
	// A SCIM CREATE must be a create, not the login-time upsert: pre-check email uniqueness and refuse any
	// collision with 409 uniqueness (RFC 7644 §3.3). Without this, UpsertExternalUser's account-linking
	// rule would silently REBIND a verified existing user's Sub (orphaning their sessions/data) or
	// destructively cascade-delete an unverified row's credentials — data loss from a provisioning CREATE.
	if existing, cerr := s.dir.UserByEmail(email); cerr == nil && existing != nil {
		scimErrorType(w, http.StatusConflict, "uniqueness", "a user with this email already exists")
		return
	} else if cerr != nil && !errors.Is(cerr, authx.ErrNoUser) {
		s.scimInternal(w, "createUser", cerr)
		return
	}
	// The userName too: an existing account with this one (its email changed since, so the check
	// above passed) would be re-pointed by the upsert — a create that is an update, past If-Match.
	if bs, ok := s.dir.(interface {
		UserBySub(sub string) (*authx.AuthUser, error)
	}); ok {
		if existing, serr := bs.UserBySub("scim:" + in.UserName); serr == nil && existing != nil {
			scimErrorType(w, http.StatusConflict, "uniqueness", "a user with this userName already exists")
			return
		}
	}
	u, err := s.dir.UpsertExternalUser("scim:"+in.UserName, email, name, true)
	if err != nil {
		if errors.Is(err, authx.ErrEmailConflict) {
			scimErrorType(w, http.StatusConflict, "uniqueness", "a user with this email already exists")
		} else {
			s.scimInternal(w, "createUser", err)
		}
		return
	}
	active := activeWithDefault(raw) // absent → true (never disable a freshly created user)
	if active != !u.Disabled {
		if derr := s.dir.SetUserDisabled(u.ID, !active); derr != nil {
			s.scimInternal(w, "createUser", derr) // not a 201 for a user the IdP asked to be inactive
			return
		}
		u.Disabled = !active
	}
	res := s.toSCIMUser(u)
	if res.Meta.Location != "" {
		w.Header().Set("Location", res.Meta.Location) // RFC 7644 §3.3
	}
	writeResource(w, http.StatusCreated, res, userVersion(u))
}

func (s *Server) getUser(w http.ResponseWriter, r *http.Request) {
	u, err := s.dir.UserByID(pathID(r))
	if err != nil {
		scimError(w, http.StatusNotFound, "user not found")
		return
	}
	v := userVersion(u)
	if ifNoneMatchSatisfied(r, v) {
		w.Header().Set("ETag", v)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeResource(w, http.StatusOK, s.toSCIMUser(u), v)
}

// validatePatchOps enforces the RFC 7644 §3.5.2 op grammar: op ∈ add|remove|replace, and a `remove`
// MUST target a path. Returns a scimType + detail (ok=false) on the first violation.
func validatePatchOps(p patchOp) (scimType, detail string, ok bool) {
	for _, op := range p.Operations {
		switch strings.ToLower(op.Op) {
		case "add", "replace":
		case "remove":
			if strings.TrimSpace(op.Path) == "" {
				return "noTarget", "a 'remove' operation requires a path", false
			}
		default:
			return "invalidValue", "unsupported PATCH op: " + op.Op, false
		}
	}
	return "", "", true
}

// patchUser handles the deprovision/reactivate flow (replace active=true/false).
func (s *Server) patchUser(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	cur, err := s.dir.UserByID(id)
	if err != nil {
		scimError(w, http.StatusNotFound, "user not found")
		return
	}
	if ifMatchFails(r, userVersion(cur)) {
		scimError(w, http.StatusPreconditionFailed, "ETag precondition failed")
		return
	}
	var p patchOp
	if json.NewDecoder(r.Body).Decode(&p) != nil {
		scimError(w, http.StatusBadRequest, "invalid PatchOp")
		return
	}
	if st, detail, ok := validatePatchOps(p); !ok {
		scimErrorType(w, http.StatusBadRequest, st, detail)
		return
	}
	// Read every op before applying any: an `active` that can't be read is refused, never skipped with
	// a 200 — the IdP would take the leaver for deprovisioned.
	for _, op := range p.Operations {
		if _, _, aerr := activeFromOp(op.Op, op.Path, op.Value); aerr != nil {
			scimErrorType(w, http.StatusBadRequest, "invalidValue", aerr.Error())
			return
		}
	}
	for _, op := range p.Operations {
		if active, ok, _ := activeFromOp(op.Op, op.Path, op.Value); ok {
			if !s.provisioned(cur) {
				scimErrorType(w, http.StatusBadRequest, "mutability", notProvisioned)
				return
			}
			// A deprovision that didn't happen is not acknowledged: the IdP takes a 200 as done and
			// never retries, and the leaver keeps their account.
			if derr := s.dir.SetUserDisabled(id, !active); errors.Is(derr, authx.ErrOrgOwnerDeprovision) {
				scimError(w, http.StatusForbidden, derr.Error())
				return
			} else if derr != nil {
				s.scimInternal(w, "patchUser", derr)
				return
			}
		}
	}
	u, uerr := s.dir.UserByID(id)
	if uerr != nil && !errors.Is(uerr, authx.ErrNoUser) {
		s.scimInternal(w, "patchUser", uerr)
		return
	}
	if uerr != nil {
		// An org-scoped directory deprovisions by REMOVING the user from the org, so the refetch
		// can legitimately miss. Render the pre-patch resource with the applied active state —
		// the resource then 404s on the next read, which is how the IdP observes the removal.
		u = cur
		for _, op := range p.Operations {
			if active, ok, _ := activeFromOp(op.Op, op.Path, op.Value); ok {
				u.Disabled = !active
			}
		}
	}
	writeResource(w, http.StatusOK, s.toSCIMUser(u), userVersion(u))
}

// putUser replaces a user (name + active; email/userName too). The Sub is preserved.
func (s *Server) putUser(w http.ResponseWriter, r *http.Request) {
	cur, err := s.dir.UserByID(pathID(r))
	if err != nil {
		scimError(w, http.StatusNotFound, "user not found")
		return
	}
	if ifMatchFails(r, userVersion(cur)) {
		scimError(w, http.StatusPreconditionFailed, "ETag precondition failed")
		return
	}
	raw, rerr := readBody(w, r)
	var in scimUser
	if rerr != nil || json.Unmarshal(raw, &in) != nil || in.UserName == "" {
		scimError(w, http.StatusBadRequest, "userName required")
		return
	}
	email := in.UserName
	if len(in.Emails) > 0 && in.Emails[0].Value != "" {
		email = in.Emails[0].Value
	}
	name := in.UserName
	if in.Name != nil && in.Name.Formatted != "" {
		name = in.Name.Formatted
	}
	active, activeStated := activeField(raw)
	// Only an account SCIM provisioned has an address SCIM may re-point. Another one — a local
	// password account, an OIDC or social sign-in, the owner — keeps its email: moving it would hand
	// that account's password reset and magic links to whoever the new address belongs to.
	moved := normEmail(email) != normEmail(cur.Email)
	if moved && !strings.HasPrefix(cur.Sub, "scim:") {
		scimErrorType(w, http.StatusBadRequest, "mutability", "the email of an account not provisioned by SCIM can't be changed here")
		return
	}
	// A replace of an account SCIM didn't provision updates its profile and leaves whether it may
	// sign in alone — unless it asks to change that, which is refused.
	if !s.provisioned(cur) && activeStated && active == cur.Disabled {
		scimErrorType(w, http.StatusBadRequest, "mutability", notProvisioned)
		return
	}
	// A deprovisioning PUT only deprovisions: refused (an org owner), it must not have changed anything.
	if !active {
		if derr := s.dir.SetUserDisabled(cur.ID, true); errors.Is(derr, authx.ErrOrgOwnerDeprovision) {
			scimError(w, http.StatusForbidden, derr.Error())
			return
		} else if derr != nil {
			s.scimInternal(w, "putUser", derr)
			return
		}
		u, uerr := s.dir.UserByID(cur.ID)
		if uerr != nil { // an org-scoped directory removes a deprovisioned user from view (see patchUser)
			u = cur
			u.Disabled = true
		}
		writeResource(w, http.StatusOK, s.toSCIMUser(u), userVersion(u))
		return
	}
	// A replace never verifies an address: an unverified account — someone's signup the IdP matched by
	// email, with that someone's password on it — stays unverified until its user proves the mailbox.
	// Only the move of a verified account SCIM provisioned keeps the IdP's word for the new address,
	// and the store then signs the account out and removes its sign-in methods: who held it before
	// keeps no way in, and nothing of theirs is handed to the new address.
	if _, uerr := s.dir.UpsertExternalUser(cur.Sub, email, name, moved && cur.EmailVerified); uerr != nil { // preserve Sub
		if errors.Is(uerr, authx.ErrEmailConflict) { // PUT would move this user onto another's email
			scimErrorType(w, http.StatusConflict, "uniqueness", "a user with this email already exists")
			return
		}
		s.scimInternal(w, "putUser", uerr)
		return
	}
	// Reactivate only when the replace says so, and only an account SCIM provisioned: a replace that
	// leaves `active` out doesn't undo an operator's disable.
	if activeStated && s.provisioned(cur) {
		if derr := s.dir.SetUserDisabled(cur.ID, false); derr != nil {
			s.scimInternal(w, "putUser", derr)
			return
		}
	}
	u, uerr := s.dir.UserByID(cur.ID)
	if uerr != nil {
		s.scimInternal(w, "putUser", uerr)
		return
	}
	writeResource(w, http.StatusOK, s.toSCIMUser(u), userVersion(u))
}

// normEmail compares addresses as the stores key them: trimmed, lower-cased.
func normEmail(e string) string { return authx.NormalizeEmail(e) }

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	if r.Header.Get("If-Match") != "" { // optimistic-concurrency precondition
		if cur, err := s.dir.UserByID(id); err == nil && ifMatchFails(r, userVersion(cur)) {
			scimError(w, http.StatusPreconditionFailed, "ETag precondition failed")
			return
		}
	}
	if cur, err := s.dir.UserByID(id); err == nil && !s.provisioned(cur) {
		scimErrorType(w, http.StatusBadRequest, "mutability", notProvisioned)
		return
	}
	// SCIM DELETE = deprovision; we soft-disable (safer than a hard delete of audit history).
	if err := s.dir.SetUserDisabled(id, true); err != nil {
		if errors.Is(err, authx.ErrOrgOwnerDeprovision) {
			scimError(w, http.StatusForbidden, err.Error())
			return
		}
		s.scimInternal(w, "deleteUser", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- Groups ---

func (s *Server) listGroups(w http.ResponseWriter, r *http.Request) {
	gs, err := s.dir.Groups()
	if err != nil {
		s.scimInternal(w, "listGroups", err)
		return
	}
	q := r.URL.Query()
	if f := q.Get("filter"); f != "" { // displayName / id with eq/ne/co/sw/ew/pr + and/or/not
		p, ferr := compileFilter(f)
		if ferr != nil {
			scimErrorType(w, http.StatusBadRequest, "invalidFilter", "invalid filter: "+ferr.Error())
			return
		}
		filtered := gs[:0]
		for i := range gs {
			g := gs[i]
			// Members load once per group, however many members[...] terms the filter has.
			var members []authx.AuthUser
			loaded := false
			load := func() []authx.AuthUser {
				if !loaded {
					members, _ = s.dir.GroupMembers(g.ID)
					loaded = true
				}
				return members
			}
			if p(groupResource(&g, load)) {
				filtered = append(filtered, gs[i])
			}
		}
		gs = filtered
	}
	sortGroups(gs, q.Get("sortBy"), q.Get("sortOrder"))
	total := len(gs)
	si, cnt := parsePaging(q.Get("startIndex"), q.Get("count"))
	pageGroups, start := paginate(gs, si, cnt)
	resources := make([]scimGroup, 0, len(pageGroups))
	for _, g := range pageGroups {
		members, _ := s.dir.GroupMembers(g.ID)
		resources = append(resources, s.toSCIMGroup(g, members))
	}
	writeSCIM(w, http.StatusOK, listEnvelope(resources, total, start))
}

// addMembers / removeMembers apply a group-membership change in one batch when the directory
// supports it (authx.BatchGroupStore), else member by member. A member value that names no user (or
// none the directory lets this server group) is skipped by the directory, not an error.
//
// A failed add is best-effort: it is logged, the response shows the membership actually stored, and
// the sync goes on (an IdP would retry a 5xx forever, and the user merely lacks a group). A failed
// REMOVE fails the request: answered 200, it would never be retried, and the user would keep what the
// group gates.
func (s *Server) addMembers(groupID string, userIDs []string) {
	if err := authx.AddGroupMembers(s.dir, userIDs, groupID); err != nil {
		s.log().Warn("scim: group membership add incomplete", "group", groupID, "error", err)
	}
}

func (s *Server) removeMembers(groupID string, userIDs []string) error {
	return authx.RemoveGroupMembers(s.dir, userIDs, groupID)
}

// setMembers makes the group's membership exactly want.
func (s *Server) setMembers(groupID string, want map[string]bool) error {
	current, err := s.dir.GroupMembers(groupID)
	if err != nil {
		return err
	}
	var toRemove []string
	for _, m := range current { // remove members no longer present
		if !want[m.ID] {
			toRemove = append(toRemove, m.ID)
		}
	}
	if err := s.removeMembers(groupID, toRemove); err != nil {
		return err
	}
	toAdd := make([]string, 0, len(want))
	for uid := range want { // add the desired set (idempotent)
		toAdd = append(toAdd, uid)
	}
	s.addMembers(groupID, toAdd)
	return nil
}

func (s *Server) createGroup(w http.ResponseWriter, r *http.Request) {
	raw, rerr := readBody(w, r)
	var in scimGroup
	if rerr != nil || json.Unmarshal(raw, &in) != nil || in.DisplayName == "" {
		scimError(w, http.StatusBadRequest, "displayName required")
		return
	}
	// A duplicate displayName is a uniqueness conflict (RFC 7644 §3.3), not an idempotent create.
	if existing, gerr := s.dir.GroupByName(in.DisplayName); gerr == nil && existing != nil {
		scimErrorType(w, http.StatusConflict, "uniqueness", "a group with this displayName already exists")
		return
	} else if gerr != nil && !errors.Is(gerr, authx.ErrNoGroup) {
		s.scimInternal(w, "createGroup lookup", gerr)
		return
	}
	g, err := s.dir.CreateGroup(in.DisplayName, "provisioned via SCIM")
	if err != nil {
		s.scimInternal(w, "createGroup", err)
		return
	}
	var toAdd []string
	for _, m := range in.Members {
		if m.Value != "" {
			toAdd = append(toAdd, m.Value)
		}
	}
	s.addMembers(g.ID, toAdd)
	members, _ := s.dir.GroupMembers(g.ID)
	res := s.toSCIMGroup(*g, members)
	if res.Meta.Location != "" {
		w.Header().Set("Location", res.Meta.Location) // RFC 7644 §3.3
	}
	writeResource(w, http.StatusCreated, res, groupVersion(*g, members))
}

// groupByID finds a group + its members by id (the DirectoryStore has no GroupByID lookup).
func (s *Server) groupByID(id string) (authx.Group, []authx.AuthUser, bool) {
	gs, _ := s.dir.Groups()
	for _, g := range gs {
		if g.ID == id {
			members, _ := s.dir.GroupMembers(id)
			return g, members, true
		}
	}
	return authx.Group{}, nil, false
}

func (s *Server) getGroup(w http.ResponseWriter, r *http.Request) {
	g, members, ok := s.groupByID(pathID(r))
	if !ok {
		scimError(w, http.StatusNotFound, "group not found")
		return
	}
	v := groupVersion(g, members)
	if ifNoneMatchSatisfied(r, v) {
		w.Header().Set("ETag", v)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeResource(w, http.StatusOK, s.toSCIMGroup(g, members), v)
}

// putGroup replaces a group's membership with the provided set (the canonical Okta/Azure group
// PUT). Group rename isn't persisted (the directory has no rename); displayName is echoed back.
func (s *Server) putGroup(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	// The group must be visible to THIS directory before we mutate its membership — otherwise an
	// out-of-scope id (another org's / a global group through an org-scoped view, where every write
	// silently no-ops) would fabricate a 200 and hide that nothing was applied.
	if _, _, ok := s.groupByID(id); !ok {
		scimError(w, http.StatusNotFound, "group not found")
		return
	}
	if r.Header.Get("If-Match") != "" {
		if g, members, ok := s.groupByID(id); ok && ifMatchFails(r, groupVersion(g, members)) {
			scimError(w, http.StatusPreconditionFailed, "ETag precondition failed")
			return
		}
	}
	var in scimGroup
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		scimError(w, http.StatusBadRequest, "invalid Group")
		return
	}
	want := map[string]bool{}
	for _, m := range in.Members {
		if m.Value != "" {
			want[m.Value] = true
		}
	}
	if err := s.setMembers(id, want); err != nil {
		s.scimInternal(w, "putGroup", err)
		return
	}
	g, members, _ := s.groupByID(id) // still present — membership edits don't delete the group
	writeResource(w, http.StatusOK, s.toSCIMGroup(g, members), groupVersion(g, members))
}

// patchGroup handles membership add/remove operations.
func (s *Server) patchGroup(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	if _, _, ok := s.groupByID(id); !ok { // see putGroup — refuse an out-of-scope group id
		scimError(w, http.StatusNotFound, "group not found")
		return
	}
	if r.Header.Get("If-Match") != "" {
		if g, members, ok := s.groupByID(id); ok && ifMatchFails(r, groupVersion(g, members)) {
			scimError(w, http.StatusPreconditionFailed, "ETag precondition failed")
			return
		}
	}
	var p patchOp
	if json.NewDecoder(r.Body).Decode(&p) != nil {
		scimError(w, http.StatusBadRequest, "invalid PatchOp")
		return
	}
	if st, detail, ok := validatePatchOps(p); !ok {
		scimErrorType(w, http.StatusBadRequest, st, detail)
		return
	}
	// Every operation is understood before any is applied: an operation this server would only skip
	// is refused (400) instead of answered 200 — the IdP takes a 200 for "the member was removed".
	type change struct {
		op  string // add | remove | replace | clear
		ids []string
	}
	var changes []change
	for _, op := range p.Operations {
		opl := strings.ToLower(op.Op)
		pathl := strings.ToLower(strings.TrimSpace(op.Path))
		switch {
		case strings.HasPrefix(pathl, "members["):
			// valuePath removal: members[value eq "42"] (the Okta/Azure single-member remove).
			uid, ok := memberIDFromValuePath(op.Path)
			if opl != "remove" || !ok {
				scimErrorType(w, http.StatusBadRequest, "invalidPath", `only remove of members[value eq "<id>"] is supported`)
				return
			}
			changes = append(changes, change{"remove", []string{uid}})
		case pathl == "members":
			switch {
			case opl == "remove" && (len(op.Value) == 0 || string(op.Value) == "null"):
				changes = append(changes, change{op: "clear"}) // `remove` on "members" with no value → clear all members
			default:
				changes = append(changes, change{opl, memberValues(op.Value)})
			}
		case pathl == "" && opl != "remove":
			// No path: the value is the (partial) resource, e.g. {"members":[…]} or {"displayName":…}.
			var res struct {
				Members *json.RawMessage `json:"members"`
			}
			if json.Unmarshal(op.Value, &res) != nil {
				scimErrorType(w, http.StatusBadRequest, "invalidValue", "a PATCH operation without a path takes an object")
				return
			}
			if res.Members != nil {
				changes = append(changes, change{opl, memberValues(*res.Members)})
			}
		default:
			// Another attribute (displayName, externalId): not stored here, so nothing to change.
		}
	}
	for _, ch := range changes {
		var err error
		switch ch.op {
		case "add":
			s.addMembers(id, ch.ids)
		case "remove":
			err = s.removeMembers(id, ch.ids)
		case "replace": // the ENTIRE membership set becomes the provided one (not merely additive)
			want := map[string]bool{}
			for _, uid := range ch.ids {
				want[uid] = true
			}
			err = s.setMembers(id, want)
		case "clear":
			err = s.setMembers(id, nil)
		}
		if err != nil {
			s.scimInternal(w, "patchGroup", err)
			return
		}
	}
	g, members, _ := s.groupByID(id) // still present — membership edits don't delete the group
	writeResource(w, http.StatusOK, s.toSCIMGroup(g, members), groupVersion(g, members))
}

func (s *Server) deleteGroup(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	// Resolve first so a missing / out-of-scope id is an RFC-correct 404 rather than a 500 (the
	// org-scoped view returns ErrNoGroup for a foreign group; an IdP would retry a 5xx forever).
	g, members, ok := s.groupByID(id)
	if !ok {
		scimError(w, http.StatusNotFound, "group not found")
		return
	}
	if r.Header.Get("If-Match") != "" && ifMatchFails(r, groupVersion(g, members)) { // optimistic-concurrency precondition
		scimError(w, http.StatusPreconditionFailed, "ETag precondition failed")
		return
	}
	if err := s.dir.DeleteGroup(id); err != nil {
		s.scimInternal(w, "deleteGroup", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- bulk ---

// bulk processes a SCIM BulkRequest by dispatching each operation through the normal route table
// (the /Bulk entry is already authenticated, so sub-requests skip auth). Operations apply in order;
// a failing op records its status and the batch continues (failOnErrors is not honored — a v0
// simplification). bulkId cross-references in payloads are not resolved.
// bulkOpKey marks a request dispatched by /Bulk, which may not itself be a /Bulk: however its path is
// spelled ("/Bulk?", "/%42ulk", an absolute URL), a nested Bulk would multiply the operation cap and
// recurse with the whole body held at each level.
type bulkOpKey struct{}

func (s *Server) bulk(w http.ResponseWriter, r *http.Request) {
	if r.Context().Value(bulkOpKey{}) != nil {
		scimError(w, http.StatusBadRequest, "a bulk operation can't be a bulk request")
		return
	}
	var req struct {
		Operations []struct {
			Method string          `json:"method"`
			Path   string          `json:"path"`
			BulkID string          `json:"bulkId"`
			Data   json.RawMessage `json:"data"`
		} `json:"Operations"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		scimError(w, http.StatusBadRequest, "invalid BulkRequest")
		return
	}
	if len(req.Operations) > maxBulkOperations {
		scimError(w, http.StatusRequestEntityTooLarge, "too many bulk operations")
		return
	}
	results := make([]map[string]any, 0, len(req.Operations))
	for _, op := range req.Operations {
		// Reject empty/nested-Bulk operations without dispatching.
		if op.Method == "" || op.Path == "" || strings.EqualFold(strings.Trim(op.Path, "/"), "Bulk") {
			results = append(results, map[string]any{"method": op.Method, "status": "400",
				"response": json.RawMessage(`{"detail":"unsupported bulk operation"}`)})
			continue
		}
		// A path relative to the SCIM root, nothing else; a malformed path or method is this operation's
		// 400, not a panic. The sub-request runs in the client's context: it stops if they go away.
		sub, serr := http.NewRequestWithContext(context.WithValue(r.Context(), bulkOpKey{}, true),
			strings.ToUpper(op.Method), op.Path, bytes.NewReader(op.Data))
		if serr != nil || !strings.HasPrefix(op.Path, "/") || sub.URL.IsAbs() || sub.URL.Host != "" {
			results = append(results, map[string]any{"method": op.Method, "status": "400",
				"response": json.RawMessage(`{"detail":"invalid bulk operation"}`)})
			continue
		}
		sub.Header.Set("Content-Type", "application/scim+json")
		rec := httptest.NewRecorder()
		s.mux.ServeHTTP(rec, sub)

		res := map[string]any{"method": strings.ToUpper(op.Method), "status": strconv.Itoa(rec.Code)}
		if op.BulkID != "" {
			res["bulkId"] = op.BulkID
		}
		if loc := rec.Header().Get("Location"); loc != "" {
			res["location"] = loc
		} else if rec.Code == http.StatusCreated { // synthesize a location from the created id
			var created struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(rec.Body.Bytes(), &created) == nil && created.ID != "" {
				res["location"] = strings.TrimRight(op.Path, "/") + "/" + created.ID
			}
		}
		if rec.Code >= http.StatusBadRequest {
			res["response"] = json.RawMessage(rec.Body.Bytes())
		}
		results = append(results, res)
	}
	writeSCIM(w, http.StatusOK, map[string]any{"schemas": []string{schemaBulkResponse}, "Operations": results})
}

// --- discovery ---

func (s *Server) serviceProviderConfig(w http.ResponseWriter, _ *http.Request) {
	writeSCIM(w, http.StatusOK, map[string]any{
		"schemas":               []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"patch":                 map[string]bool{"supported": true},
		"bulk":                  map[string]any{"supported": true, "maxOperations": maxBulkOperations, "maxPayloadSize": 1048576},
		"filter":                map[string]any{"supported": true, "maxResults": maxResults},
		"changePassword":        map[string]bool{"supported": false},
		"sort":                  map[string]bool{"supported": true},
		"etag":                  map[string]bool{"supported": true},
		"authenticationSchemes": []map[string]string{{"type": "oauthbearertoken", "name": "Bearer Token"}},
	})
}

func (s *Server) resourceTypes(w http.ResponseWriter, _ *http.Request) {
	writeSCIM(w, http.StatusOK, []map[string]any{
		{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": "User", "name": "User", "endpoint": "/Users", "schema": schemaUser},
		{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": schemaGroup},
	})
}

// schemasEndpoint returns the supported resource schemas as a SCIM ListResponse (RFC 7644 §4).
func (s *Server) schemasEndpoint(w http.ResponseWriter, _ *http.Request) {
	docs := schemaDocs()
	writeSCIM(w, http.StatusOK, listEnvelope(docs, len(docs), 1))
}

// schemaByID serves a single schema document by URN (RFC 7644 §4), 404 if unknown.
func (s *Server) schemaByID(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	for _, doc := range schemaDocs() {
		if doc["id"] == id {
			writeSCIM(w, http.StatusOK, doc)
			return
		}
	}
	scimError(w, http.StatusNotFound, "no such schema: "+id)
}

// scimAttr builds one attribute descriptor for a schema document (RFC 7643 §7).
func scimAttr(name, typ string, multi, required, caseExact bool, mutability, returned, uniqueness string) map[string]any {
	return map[string]any{
		"name": name, "type": typ, "multiValued": multi, "required": required,
		"caseExact": caseExact, "mutability": mutability, "returned": returned, "uniqueness": uniqueness,
	}
}

// schemaDocs returns the full User + Group core schema documents this server actually supports.
func schemaDocs() []map[string]any {
	userAttrs := []map[string]any{
		scimAttr("userName", "string", false, true, false, "readWrite", "default", "server"),
		{
			"name": "name", "type": "complex", "multiValued": false, "required": false,
			"mutability": "readWrite", "returned": "default", "uniqueness": "none",
			"subAttributes": []map[string]any{
				scimAttr("formatted", "string", false, false, false, "readWrite", "default", "none"),
			},
		},
		{
			"name": "emails", "type": "complex", "multiValued": true, "required": false,
			"mutability": "readWrite", "returned": "default", "uniqueness": "none",
			"subAttributes": []map[string]any{
				scimAttr("value", "string", false, false, false, "readWrite", "default", "none"),
				scimAttr("primary", "boolean", false, false, false, "readWrite", "default", "none"),
			},
		},
		scimAttr("active", "boolean", false, false, false, "readWrite", "default", "none"),
	}
	groupAttrs := []map[string]any{
		scimAttr("displayName", "string", false, true, false, "readWrite", "default", "none"),
		{
			"name": "members", "type": "complex", "multiValued": true, "required": false,
			"mutability": "readWrite", "returned": "default", "uniqueness": "none",
			"subAttributes": []map[string]any{
				scimAttr("value", "string", false, false, false, "immutable", "default", "none"),
				scimAttr("display", "string", false, false, false, "immutable", "default", "none"),
			},
		},
	}
	return []map[string]any{
		{
			"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Schema"},
			"id":      schemaUser, "name": "User", "description": "User Account",
			"attributes": userAttrs,
			"meta":       map[string]any{"resourceType": "Schema", "location": "/Schemas/" + schemaUser},
		},
		{
			"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Schema"},
			"id":      schemaGroup, "name": "Group", "description": "Group",
			"attributes": groupAttrs,
			"meta":       map[string]any{"resourceType": "Schema", "location": "/Schemas/" + schemaGroup},
		},
	}
}

// --- patch / member-value parsers ---

// errActive: a PATCH names `active` with something that isn't a boolean.
var errActive = errors.New("active must be true or false")

// activeFromOp returns the boolean of an op on `active` — by path, or as a member of a pathless op's
// value — and whether the op is one. The attribute's name is case-insensitive and may carry the User
// schema's URN (RFC 7644 §3.10). An op on it that can't be read as a boolean, or that removes it, is
// errActive: the caller refuses it.
func activeFromOp(op, path string, value json.RawMessage) (active, ok bool, err error) {
	path = strings.TrimSpace(path)
	if isActiveAttr(path) {
		if strings.EqualFold(op, "remove") {
			return false, false, errActive
		}
		active, err = parseActive(value)
		return active, err == nil, err
	}
	if path != "" && !strings.EqualFold(path, schemaUser) {
		return false, false, nil
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(value, &m) != nil {
		return false, false, nil
	}
	for k, v := range m {
		if !isActiveAttr(k) {
			continue
		}
		b, perr := parseActive(v)
		if perr != nil || (ok && b != active) { // two spellings that disagree: neither is guessed at
			return false, false, errActive
		}
		active, ok = b, true
	}
	return active, ok, nil
}

func isActiveAttr(name string) bool {
	name = strings.TrimSpace(name)
	return strings.EqualFold(name, "active") || strings.EqualFold(name, schemaUser+":active")
}

// parseActive reads a boolean, also as a string in any case: Microsoft Entra sends "False" in a
// PATCH unless its tenant URL carries a compatibility flag.
func parseActive(value json.RawMessage) (bool, error) {
	var b *bool
	if json.Unmarshal(value, &b) == nil && b != nil {
		return *b, nil
	}
	var s string
	if json.Unmarshal(value, &s) == nil {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
	}
	return false, errActive
}

// memberValuePath is the one member valuePath this server applies: members[value eq "<id>"].
var memberValuePath = regexp.MustCompile(`(?i)^\s*members\[\s*value\s+eq\s+"([^"]+)"\s*\]\s*$`)

// memberIDFromValuePath extracts the (opaque) user id from the valuePath `members[value eq "42"]`
// (the Okta/Azure member-removal form), and reports false for any other filter: one read loosely —
// the first quoted string of `members[value ne "42"]`, say — would remove the wrong member.
func memberIDFromValuePath(path string) (string, bool) {
	m := memberValuePath.FindStringSubmatch(path)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// memberValues extracts the (opaque) user ids from a members patch value ([{value:"1"}] or {value:"1"}).
func memberValues(value json.RawMessage) []string {
	var arr []scimMember
	if json.Unmarshal(value, &arr) == nil && len(arr) > 0 {
		return idsOf(arr)
	}
	var one scimMember
	if json.Unmarshal(value, &one) == nil && one.Value != "" {
		return idsOf([]scimMember{one})
	}
	return nil
}

func idsOf(ms []scimMember) []string {
	var out []string
	for _, m := range ms {
		if m.Value != "" {
			out = append(out, m.Value)
		}
	}
	return out
}
