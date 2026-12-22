package authx

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
)

// --- access control: groups (the per-group analog of an IdP's per-client access, for a BFF) ---

// RequireGroupsHTTP is net/http middleware permitting only principals (a session user gated by
// GateHTTP, OR a valid API key) in at least one of the named groups. Empty names = any AUTHENTICATED
// principal (a session or a valid key) — NOT anonymous access; an unauthenticated request is refused.
func (a *Authenticator) RequireGroupsHTTP(groups ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(groups) == 0 {
				if !a.authenticated(r) {
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden: authentication required"})
					return
				}
				next.ServeHTTP(w, r)
				return
			}
			if !hasAnyGroup(a.requestGroups(r), groups) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden: requires group membership"})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// authenticated reports whether the request carries a GLOBAL principal: a session attached by
// GateHTTP, or a GLOBAL API key that may act on the app's routes (appKey). An org-bound key is not a
// global principal (it authorizes only its org's surfaces), so it does NOT satisfy an empty-groups
// RequireGroupsHTTP.
func (a *Authenticator) authenticated(r *http.Request) bool {
	if _, _, ok := SessionFromRequest(r); ok {
		return true
	}
	_, ok := a.appKey(r)
	return ok
}

// appKey returns the API key a request presents as its principal on the app's own routes: a valid
// GLOBAL key carrying ScopeApp (or "*"). Scopes are deny-by-default here as everywhere — a key with
// none, or one minted only for the admin API or a SCIM mount, is not let through the app's gate.
func (a *Authenticator) appKey(r *http.Request) (*APIKeyInfo, bool) {
	key := bearerToken(r.Header.Get("Authorization"))
	if key == "" {
		return nil, false
	}
	info, ok := a.ValidateAPIKey(key)
	if !ok || info.OrgID != "" || !KeyHasScope(info, ScopeApp) {
		return nil, false
	}
	return info, true
}

// GroupsFromRequest returns the groups of the session attached by GateHTTP, as of sign-in
// (RequireGroupsHTTP re-checks directory groups live).
func GroupsFromRequest(r *http.Request) []string {
	if sc, ok := r.Context().Value(sessionCtxKey).(*SessionClaims); ok && sc != nil {
		return sc.Groups
	}
	return nil
}

// requestGroups returns the groups of whichever principal authenticated the request — the gated
// session user, plus a GLOBAL API key's groups if the request presents one for the app (appKey). An org-bound
// key's groups never merge: group gates are global surfaces, outside an org key's blast radius.
func (a *Authenticator) requestGroups(r *http.Request) []string {
	have := a.sessionGroups(r)
	if info, ok := a.appKey(r); ok {
		have = append(have, info.Groups...)
	}
	return have
}

// sessionGroups is the gated session's global groups: re-read from the directory when that's where
// they came from at sign-in (so a removal, or a deleted group, takes effect at once — a failed lookup
// grants none), else the IdP-asserted ones the session carries.
func (a *Authenticator) sessionGroups(r *http.Request) []string {
	sc, ok := r.Context().Value(sessionCtxKey).(*SessionClaims)
	if !ok || sc == nil {
		return nil
	}
	if !sc.DirGroups || a.dir == nil || a.creds == nil {
		return sc.Groups
	}
	u, err := a.creds.UserBySub(sc.Subject)
	if err != nil {
		return nil
	}
	if blocked, _ := u.loginBlocked(); blocked { // without a SessionStore a ban doesn't end the cookie
		return nil
	}
	gs, err := a.dir.UserGroups(u.ID)
	if err != nil {
		return nil
	}
	return groupNames(globalGroups(gs))
}

// --- API keys ---

const apiKeyPrefix = "axk_"

// generateAPIKey returns (raw, prefix, hash). The raw key is shown ONCE; only the hash is stored.
func generateAPIKey() (raw, prefix string, hash []byte) {
	raw = apiKeyPrefix + randToken()
	prefix = raw
	if len(raw) > 12 {
		prefix = raw[:12]
	}
	return raw, prefix, hashToken(raw)
}

// ValidateAPIKey resolves a raw GLOBAL API key to its info if it exists and is not expired (and
// stamps last-used). An org-bound key is refused, as by every global surface. It does NOT check
// scopes — a key granted nothing passes — so gate a surface with ValidateAPIKeyScope (global
// surfaces, e.g. the global SCIM server) or ValidateOrgAPIKeyScope (an org's surfaces), not with it.
func (a *Authenticator) ValidateAPIKey(raw string) (*APIKeyInfo, bool) {
	info, ok := a.lookupAPIKey(raw)
	if !ok || info.OrgID != "" {
		return nil, false
	}
	return info, true
}

// lookupAPIKey resolves any live key, global or org-bound (stamping last-used).
func (a *Authenticator) lookupAPIKey(raw string) (*APIKeyInfo, bool) {
	if a.dir == nil || raw == "" {
		return nil, false
	}
	info, err := a.dir.APIKeyByHash(hashToken(raw))
	if err != nil || (info.ExpiresAt != nil && time.Now().After(*info.ExpiresAt)) {
		return nil, false
	}
	_ = a.dir.TouchAPIKey(info.ID)
	return info, true
}

// ValidateAPIKeyScope is ValidateAPIKey plus a scope check — convenient for gating a GLOBAL
// surface (e.g. the global SCIM server) to keys that carry a specific scope:
//
//	scim.NewServer(store, func(t string) bool { return authn.ValidateAPIKeyScope(t, "scim") })
//
// Org-bound keys (OrgID != "") are REFUSED here — a key bound to one org grants nothing outside
// it; gate per-org surfaces with ValidateOrgAPIKeyScope instead.
func (a *Authenticator) ValidateAPIKeyScope(raw, scope string) bool {
	info, ok := a.ValidateAPIKey(raw)
	return ok && KeyHasScope(info, scope) && info.OrgID == ""
}

func bearerToken(h string) string {
	const p = "Bearer "
	if strings.HasPrefix(h, p) {
		return strings.TrimSpace(h[len(p):])
	}
	return ""
}

// --- admin REST API ---

// adminGuard permits the instance owner (OWNER_EMAIL session, resolved from the cookie) or a valid
// API key carrying the 'admin' scope. The owner mints the first admin key via an owner session.
func (a *Authenticator) adminGuard(c *reqCtx) bool {
	// An admin-scoped API key OR an owner session grants access. Check BOTH before failing, so a valid
	// owner session isn't rejected merely because a stray/invalid Bearer header is also present.
	keyPresent, keyValidNoScope := false, false
	if key := bearerToken(c.GetHeader("Authorization")); key != "" {
		keyPresent = true
		if info, ok := a.lookupAPIKey(key); ok { // org-bound too: a real key without global admin is a 403
			// An ORG-BOUND key never grants GLOBAL admin, whatever scopes it carries — its blast
			// radius is its org (ValidateOrgAPIKeyScope). Only a global key passes here.
			if KeyHasScope(info, "admin") && info.OrgID == "" {
				return true
			}
			keyValidNoScope = true
		}
	}
	// An impersonation session must NOT be able to act as admin (it carries ImpersonatedBy), even if
	// the impersonated user happens to be the owner.
	if sc := a.sessionOf(c); sc != nil && sc.ImpersonatedBy == "" && a.isOwnerSession(sc) {
		return true
	}
	switch {
	case keyValidNoScope:
		// A valid key that merely lacks the scope is 403 insufficient_scope (RFC 6750 §3.1).
		c.JSON(http.StatusForbidden, H{"error": "insufficient_scope: the 'admin' scope is required"})
	case keyPresent:
		// RFC 6750 §3.1: an invalid/expired token is 401 invalid_token with a challenge.
		c.w.Header().Set("WWW-Authenticate", `Bearer realm="auth", error="invalid_token"`)
		c.JSON(http.StatusUnauthorized, H{"error": "API key is invalid or expired"})
	default:
		// No credentials presented → challenge for a Bearer token (RFC 6750 §3).
		c.w.Header().Set("WWW-Authenticate", `Bearer realm="auth"`)
		c.JSON(http.StatusUnauthorized, H{"error": "owner session or API key with 'admin' scope required"})
	}
	return false
}

// adminActor names who an admin request acts as, for the audit trail and the impersonation marker:
// "apikey:<id>" when an admin key authorizes it — whatever session cookie rides along — else the owner
// session's subject. "" when neither does (adminGuard refuses the request).
func (a *Authenticator) adminActor(c *reqCtx) string {
	if key := bearerToken(c.GetHeader("Authorization")); key != "" {
		if info, ok := a.lookupAPIKey(key); ok && KeyHasScope(info, "admin") && info.OrgID == "" {
			return "apikey:" + info.ID
		}
	}
	if sc := a.sessionOf(c); sc != nil && sc.ImpersonatedBy == "" && a.isOwnerSession(sc) {
		return sc.Subject
	}
	return ""
}

// mintingKey returns the admin API key that authorizes this request, nil when the owner's session does.
func (a *Authenticator) mintingKey(c *reqCtx) *APIKeyInfo {
	if key := bearerToken(c.GetHeader("Authorization")); key != "" {
		if info, ok := a.lookupAPIKey(key); ok && KeyHasScope(info, "admin") && info.OrgID == "" {
			return info
		}
	}
	return nil
}

// wrapAdmin is wrap for the admin API: every state-changing call leaves an audit row naming who made
// it (adminActor), what it was (the route), the user it was about when the route names one, and
// whether it succeeded. The verbs that say more (a ban's reason) add their own row.
func (a *Authenticator) wrapAdmin(h func(*reqCtx)) http.HandlerFunc {
	inner := a.wrap(h)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || a.creds == nil {
			inner(w, r)
			return
		}
		actor := a.adminActor(a.newCtx(w, r)) // before the call: it may end the actor's own session
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		inner(sw, r)
		if actor == "" {
			return // refused by adminGuard: not an admin action
		}
		target := r.PathValue("userId")
		if target == "" && strings.Contains(r.Pattern, "/users/{id}") {
			target = r.PathValue("id")
		}
		a.creds.RecordAudit(target, "", a.clientIP(r), "admin", r.Pattern, sw.status < 400, actor)
	}
}

// statusWriter remembers the status a handler answered with.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

// ownerShielded refuses (403) an admin verb that would change the owner's account when an API key
// is what authorizes it, and reports whether it did. An admin key runs the admin API, but the owner
// is who can take a key away: a key that could ban, delete or re-password the owner, or sign in as
// them, would be the owner — and a leaked one could lock the owner out. The owner's own session
// still may. The address is what is shielded, verified or not: a key that could delete an owner's
// account before it is verified could put its own in its place.
func (a *Authenticator) ownerShielded(c *reqCtx, target *AuthUser) bool {
	return target != nil && a.ownerEmailShielded(c, target.Email)
}

// ownerEmailShielded is ownerShielded for an address, whether or not an account has it yet: whoever
// creates the account at OWNER_EMAIL, with a password of their choosing, is the owner.
func (a *Authenticator) ownerEmailShielded(c *reqCtx, email string) bool {
	if !a.isOwnerEmail(email) {
		return false
	}
	if !strings.HasPrefix(a.adminActor(c), "apikey:") {
		return false
	}
	c.JSON(http.StatusForbidden, H{"error": "the owner's account can only be changed from an owner session"})
	return true
}

// isOwnerSession reports whether a session is the instance owner's. With a CredentialStore the owner
// is the LIVE account behind the session — its stored, verified address equal to OWNER_EMAIL, and
// allowed to sign in — not whatever email the cookie was minted with (an address can be re-pointed or
// asserted by a provisioning source, and a cookie outlives a change). Without one (a stateless OIDC
// deployment) the cookie's email, from the IdP's verified login, is all there is. Both compare
// exactly after normalization: Unicode case-folding would let a distinct address ("ſ" for "s") pass.
func (a *Authenticator) isOwnerSession(sc *SessionClaims) bool {
	if a.cfg.OwnerEmail == "" {
		return false
	}
	if a.creds == nil {
		return a.isOwnerEmail(sc.Email)
	}
	u, err := a.creds.UserBySub(sc.Subject)
	if err != nil || !u.EmailVerified {
		return false
	}
	if blocked, _ := u.loginBlocked(); blocked {
		return false
	}
	return a.isOwnerEmail(u.Email)
}

// adminRoutes mounts the admin REST API under /auth/admin (called by routes() when a directory
// store is wired). Each handler self-gates via adminGuard.
func (a *Authenticator) adminRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /auth/admin/groups", a.wrapAdmin(a.adminListGroups))
	mux.HandleFunc("POST /auth/admin/groups", a.wrapAdmin(a.adminCreateGroup))
	mux.HandleFunc("DELETE /auth/admin/groups/{id}", a.wrapAdmin(a.adminDeleteGroup))
	mux.HandleFunc("POST /auth/admin/groups/{id}/members/{userId}", a.wrapAdmin(a.adminAddMember))
	mux.HandleFunc("DELETE /auth/admin/groups/{id}/members/{userId}", a.wrapAdmin(a.adminRemoveMember))
	mux.HandleFunc("GET /auth/admin/groups/{id}/members", a.wrapAdmin(a.adminGroupMembers))
	mux.HandleFunc("GET /auth/admin/users", a.wrapAdmin(a.adminListUsers))
	mux.HandleFunc("POST /auth/admin/users", a.wrapAdmin(a.adminCreateUser))
	mux.HandleFunc("POST /auth/admin/users/{id}/disabled", a.wrapAdmin(a.adminSetDisabled))
	mux.HandleFunc("POST /auth/admin/users/{id}/password", a.wrapAdmin(a.adminSetPassword))
	mux.HandleFunc("POST /auth/admin/users/{id}/ban", a.wrapAdmin(a.adminSetBan))
	mux.HandleFunc("DELETE /auth/admin/users/{id}", a.wrapAdmin(a.adminDeleteUser))
	mux.HandleFunc("POST /auth/admin/users/{id}/impersonate", a.wrapAdmin(a.adminImpersonate))
	mux.HandleFunc("GET /auth/admin/users/{id}/sessions", a.wrapAdmin(a.adminListUserSessions))
	mux.HandleFunc("POST /auth/admin/users/{id}/sessions/revoke", a.wrapAdmin(a.adminRevokeUserSessions))
	mux.HandleFunc("GET /auth/admin/apikeys", a.wrapAdmin(a.adminListKeys))
	mux.HandleFunc("POST /auth/admin/apikeys", a.wrapAdmin(a.adminCreateKey))
	mux.HandleFunc("DELETE /auth/admin/apikeys/{id}", a.wrapAdmin(a.adminRevokeKey))
}

// paramID reads an opaque entity-id path parameter; on a missing/blank value it writes a 400 and
// returns ok=false so the caller stops. The id is passed to the store verbatim (the store validates
// its own key format) — the auth package never parses it (see AuthUser.ID).
func paramID(c *reqCtx, name string) (string, bool) {
	id := strings.TrimSpace(c.Param(name))
	if id == "" {
		c.JSON(http.StatusBadRequest, H{"error": "invalid " + name})
		return "", false
	}
	return id, true
}

// adminFail logs the internal error (for the operator) and returns a generic message to the client,
// so store internals (SQL text, driver errors) never leak over the admin API.
func (a *Authenticator) adminFail(c *reqCtx, code int, msg string, err error) {
	if err != nil {
		a.log().Error("authx admin: "+msg, "error", err)
	}
	c.JSON(code, H{"error": msg})
}

func (a *Authenticator) adminListGroups(c *reqCtx) {
	if !a.adminGuard(c) {
		return
	}
	gs, err := a.dir.Groups()
	if err != nil {
		a.adminFail(c, http.StatusInternalServerError, "could not list groups", err)
		return
	}
	c.JSON(http.StatusOK, H{"groups": gs})
}

func (a *Authenticator) adminCreateGroup(c *reqCtx) {
	if !a.adminGuard(c) {
		return
	}
	var body struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Name) == "" {
		c.JSON(http.StatusBadRequest, H{"error": "name required"})
		return
	}
	// A duplicate name is a client-side conflict (409); anything else from the store is a 500.
	if existing, gerr := a.dir.GroupByName(strings.TrimSpace(body.Name)); gerr == nil && existing != nil {
		c.JSON(http.StatusConflict, H{"error": "a group with that name already exists"})
		return
	}
	g, err := a.dir.CreateGroup(body.Name, body.Description)
	if err != nil {
		a.adminFail(c, http.StatusInternalServerError, "could not create group", err)
		return
	}
	c.JSON(http.StatusOK, g)
}

func (a *Authenticator) adminDeleteGroup(c *reqCtx) {
	if !a.adminGuard(c) {
		return
	}
	id, ok := paramID(c, "id")
	if !ok {
		return
	}
	if err := a.dir.DeleteGroup(id); err != nil {
		a.adminFail(c, http.StatusInternalServerError, "could not delete group", err)
		return
	}
	c.JSON(http.StatusOK, H{"ok": true})
}

// globalGroup reports whether gid is a global group, answering 404 for an org's: the global verbs
// don't reach into an org's groups (its own verbs, under /auth/admin/orgs/{id}/groups, check that the
// user is a member of the org).
func (a *Authenticator) globalGroup(c *reqCtx, gid string) bool {
	od := a.orgDir()
	if od == nil {
		return true
	}
	if org, err := od.OrgOfGroup(gid); err == nil && org != "" {
		c.JSON(http.StatusNotFound, H{"error": "no such group (an organization's groups are managed under /auth/admin/orgs/{id}/groups)"})
		return false
	}
	return true
}

func (a *Authenticator) adminAddMember(c *reqCtx) {
	if !a.adminGuard(c) {
		return
	}
	uid, ok := paramID(c, "userId")
	gid, ok2 := paramID(c, "id")
	if !ok || !ok2 {
		return
	}
	if !a.globalGroup(c, gid) {
		return
	}
	if _, err := a.dir.UserByID(uid); err != nil { // a membership for an id nobody has yet would be the next such user's
		c.JSON(http.StatusNotFound, H{"error": "no such user"})
		return
	}
	if err := a.dir.AddUserToGroup(uid, gid); err != nil {
		a.adminFail(c, http.StatusInternalServerError, "could not add member", err)
		return
	}
	c.JSON(http.StatusOK, H{"ok": true})
}

func (a *Authenticator) adminRemoveMember(c *reqCtx) {
	if !a.adminGuard(c) {
		return
	}
	uid, ok := paramID(c, "userId")
	gid, ok2 := paramID(c, "id")
	if !ok || !ok2 {
		return
	}
	if !a.globalGroup(c, gid) {
		return
	}
	if err := a.dir.RemoveUserFromGroup(uid, gid); err != nil {
		a.adminFail(c, http.StatusInternalServerError, "could not remove member", err)
		return
	}
	c.JSON(http.StatusOK, H{"ok": true})
}

func (a *Authenticator) adminGroupMembers(c *reqCtx) {
	if !a.adminGuard(c) {
		return
	}
	id, ok := paramID(c, "id")
	if !ok {
		return
	}
	members, err := a.dir.GroupMembers(id)
	if err != nil {
		a.adminFail(c, http.StatusInternalServerError, "could not list members", err)
		return
	}
	c.JSON(http.StatusOK, H{"members": members})
}

func (a *Authenticator) adminListUsers(c *reqCtx) {
	if !a.adminGuard(c) {
		return
	}
	users, err := a.dir.ListUsers()
	if err != nil {
		a.adminFail(c, http.StatusInternalServerError, "could not list users", err)
		return
	}
	c.JSON(http.StatusOK, H{"users": users})
}

func (a *Authenticator) adminSetDisabled(c *reqCtx) {
	if !a.adminGuard(c) {
		return
	}
	id, ok := paramID(c, "id")
	if !ok {
		return
	}
	// The flag is required: a body that doesn't parse, or leaves it out, must not read as
	// {"disabled": false} and re-enable the user.
	var body struct {
		Disabled *bool `json:"disabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Disabled == nil {
		c.JSON(http.StatusBadRequest, H{"error": "disabled (true or false) is required"})
		return
	}
	u, uerr := a.dir.UserByID(id)
	if uerr != nil {
		c.JSON(http.StatusNotFound, H{"error": "no such user"})
		return
	}
	if a.ownerShielded(c, u) {
		return
	}
	if err := a.dir.SetUserDisabled(id, *body.Disabled); err != nil {
		a.adminFail(c, http.StatusInternalServerError, "could not update user", err)
		return
	}
	// Parity with ban: when disabling and a SessionStore is wired, cut the user's live sessions so the
	// disable takes effect immediately instead of lingering until the cookie expires.
	if *body.Disabled {
		err := a.revokeSessions(u.Sub)
		a.accessEnded(u, id, AccessEndDisabled)
		if err != nil {
			a.adminFail(c, http.StatusInternalServerError, "the user is disabled, but their sessions could not be ended — try again", err)
			return
		}
	}
	c.JSON(http.StatusOK, H{"ok": true, "disabled": *body.Disabled})
}

func (a *Authenticator) adminListKeys(c *reqCtx) {
	if !a.adminGuard(c) {
		return
	}
	keys, err := a.dir.ListAPIKeys()
	if err != nil {
		a.adminFail(c, http.StatusInternalServerError, "could not list API keys", err)
		return
	}
	c.JSON(http.StatusOK, H{"apiKeys": keys})
}

func (a *Authenticator) adminCreateKey(c *reqCtx) {
	if !a.adminGuard(c) {
		return
	}
	var body struct {
		Name      string   `json:"name"`
		Groups    []string `json:"groups"`
		Scopes    []string `json:"scopes"`    // deny-by-default: empty grants NOTHING; e.g. ["admin"], ["scim"], ["*"]
		ExpiresAt *string  `json:"expiresAt"` // optional RFC3339
		Org       string   `json:"org"`       // optional org ID or slug: mints an ORG-BOUND key (see APIKeyInfo.OrgID)
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Name) == "" {
		c.JSON(http.StatusBadRequest, H{"error": "name required"})
		return
	}
	// A store may keep these as comma-separated lists (gormstore does): "x,*" would come back as two.
	for _, v := range append(slices.Clone(body.Groups), body.Scopes...) {
		if strings.ContainsAny(v, ", \t\r\n") || v == "" {
			c.JSON(http.StatusBadRequest, H{"error": "a group or scope can't be empty or contain a comma or whitespace"})
			return
		}
	}
	var expires *time.Time
	if body.ExpiresAt != nil && *body.ExpiresAt != "" {
		t, perr := time.Parse(time.RFC3339, *body.ExpiresAt)
		if perr != nil {
			c.JSON(http.StatusBadRequest, H{"error": "expiresAt must be RFC3339"})
			return
		}
		expires = &t
	}
	// A key mints no key wider or longer-lived than itself: otherwise one leaked short-lived admin key
	// is a permanent root key. (An org-bound key's scopes reach only its org; its expiry is still
	// capped.) The owner's session mints anything.
	if minter := a.mintingKey(c); minter != nil {
		if strings.TrimSpace(body.Org) == "" {
			for _, sc := range body.Scopes {
				if !KeyHasScope(minter, sc) {
					c.JSON(http.StatusForbidden, H{"error": "an API key can't grant a scope it doesn't have: " + sc})
					return
				}
			}
			// Its groups too, unless it is a root key: a group gate would take the new key for a member.
			for _, g := range body.Groups {
				if !slices.Contains(minter.Scopes, "*") && !slices.Contains(minter.Groups, g) {
					c.JSON(http.StatusForbidden, H{"error": "an API key can't grant a group it isn't in: " + g})
					return
				}
			}
		}
		if minter.ExpiresAt != nil && (expires == nil || expires.After(*minter.ExpiresAt)) {
			if expires != nil {
				c.JSON(http.StatusForbidden, H{"error": "an API key can't mint a key that outlives it"})
				return
			}
			t := *minter.ExpiresAt
			expires = &t
		}
	}
	raw, prefix, hash := generateAPIKey()
	var info *APIKeyInfo
	var err error
	if target := strings.TrimSpace(body.Org); target != "" {
		od := a.orgDir()
		if od == nil || a.orgs == nil {
			c.JSON(http.StatusNotImplemented, H{"error": "org-bound API keys are not available (the stores don't support organizations)"})
			return
		}
		org, oerr := a.resolveOrg(target)
		if errors.Is(oerr, ErrNoOrg) {
			c.JSON(http.StatusNotFound, H{"error": "no such organization"})
			return
		}
		if oerr != nil {
			a.adminFail(c, http.StatusInternalServerError, "could not resolve organization", oerr)
			return
		}
		info, err = od.CreateOrgAPIKey(org.ID, body.Name, body.Groups, body.Scopes, prefix, hash, expires)
	} else {
		info, err = a.dir.CreateAPIKey(body.Name, body.Groups, body.Scopes, prefix, hash, expires)
	}
	if err != nil {
		a.adminFail(c, http.StatusInternalServerError, "could not create API key", err)
		return
	}
	// The raw key is returned ONCE here and never again.
	c.JSON(http.StatusOK, H{"key": raw, "apiKey": info})
}

func (a *Authenticator) adminRevokeKey(c *reqCtx) {
	if !a.adminGuard(c) {
		return
	}
	id, ok := paramID(c, "id")
	if !ok {
		return
	}
	if err := a.dir.RevokeAPIKey(id); err != nil {
		a.adminFail(c, http.StatusInternalServerError, "could not revoke API key", err)
		return
	}
	c.JSON(http.StatusOK, H{"ok": true})
}
