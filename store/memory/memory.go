// Package memory is a zero-dependency, in-memory reference implementation of
// authx.CredentialStore (+ the safe verified-email linking rule). It's intended for tests,
// demos, and single-process deployments; state is lost on restart and not shared across
// replicas. For production use gormstore.
package memory

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	authx "github.com/alex-savin/go-auth-x"
)

// Uniqueness violations mirrored from gormstore's unique indexes (parity for tests/demos).
var (
	errDuplicateCredential = errors.New("memory: credential already registered")
	errDuplicateGroup      = errors.New("memory: a group with that name already exists")
	errDuplicateOrg        = errors.New("memory: an organization with that slug already exists")
)

type user struct {
	id                   uint
	sub                  string
	email, name          string
	emailVerified        bool
	disabled             bool
	banned               bool
	bannedUntil          time.Time
	banReason            string
	webauthnHandle       []byte
	createdAt, updatedAt time.Time
}

type passkey struct {
	p      authx.Passkey
	userID uint
}

type token struct {
	purpose    string
	userID     uint
	email      string
	hash       []byte
	expiresAt  time.Time
	consumedAt *time.Time
}

type emailOTP struct {
	codeHash    []byte
	attempts    int
	maxAttempts int
	expiresAt   time.Time
}

type sessionRec struct {
	rec     authx.SessionRecord
	revoked bool
}

type audit struct {
	userID    uint
	email     string
	method    string
	success   bool
	createdAt time.Time
}

// Store is an in-memory CredentialStore.
type Store struct {
	mu        sync.Mutex
	seq       uint
	users     map[uint]*user
	passwords map[uint]struct{ hash, algo string }
	passkeys  map[uint]*passkey // keyed by passkey id
	pkSeq     uint
	oauth     map[string]uint // (provider|subject) -> userID
	tokens    []*token
	otps      map[string]*emailOTP // (purpose|email) -> code
	sessions  map[string]*sessionRec
	audits    []*audit
	// directory state
	groups      map[uint]*authx.Group
	groupSeq    uint
	memberships map[uint]map[uint]bool // userID -> set of groupID
	apikeys     map[uint]*apiKey
	apiSeq      uint
	// org state
	orgs       map[uint]*org
	orgSeq     uint
	orgMembers map[uint]map[uint]string // orgID -> userID -> role
	orgInvites map[uint]*orgInvite      // inviteID -> pending/consumed invite record
	inviteSeq  uint
	// 2fa state
	totp     map[uint]*totpRec
	recovery map[uint]map[string]bool // userID -> set of hex(sha256(code))
	// oauth provider state (maps created lazily by initOAuthLocked)
	oauthClients  map[string]*authx.OAuthClient
	oauthRequests map[string]*authx.OAuthAuthRequest
	oauthGrants   map[string]*authx.OAuthGrant
	oauthAccess   map[string]*authx.OAuthAccessToken  // by ID
	oauthRefresh  map[string]*authx.OAuthRefreshToken // by hash
	oauthKeys     []authx.OAuthSigningKey
}

type totpRec struct {
	secret   string
	enabled  bool
	lastStep uint64
}

type apiKey struct {
	info authx.APIKeyInfo
	hash string
}

// New returns an empty in-memory store.
func New() *Store {
	return &Store{
		users:       map[uint]*user{},
		passwords:   map[uint]struct{ hash, algo string }{},
		passkeys:    map[uint]*passkey{},
		oauth:       map[string]uint{},
		otps:        map[string]*emailOTP{},
		sessions:    map[string]*sessionRec{},
		groups:      map[uint]*authx.Group{},
		memberships: map[uint]map[uint]bool{},
		apikeys:     map[uint]*apiKey{},
		orgs:        map[uint]*org{},
		orgMembers:  map[uint]map[uint]string{},
		orgInvites:  map[uint]*orgInvite{},
		totp:        map[uint]*totpRec{},
		recovery:    map[uint]map[string]bool{},
	}
}

func norm(e string) string { return authx.NormalizeEmail(e) }

func randID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// idStr renders an internal numeric key as its opaque public string ID (decimal) — the boundary
// conversion the opaque string ID prescribes (parity with gormstore). Internal keys are always >= 1,
// so idStr is only ever handed a real entity id; the no-user token/audit key 0 goes through userIDStr.
func idStr(id uint) string { return strconv.FormatUint(uint64(id), 10) }

// parseID maps an opaque ID back to its internal numeric key. A malformed/empty/zero ID is simply an
// ID that cannot exist, so callers treat !ok as the miss sentinel (ErrNoUser/ErrNoGroup/…), or as a
// no-op for idempotent deletes — never index a map with a coerced 0.
func parseID(s string) (uint, bool) {
	n, err := strconv.ParseUint(s, 10, 64)
	// Canonical form only: "01" must not name the entity "1" (it would slip past a string
	// comparison of ids, e.g. the last-owner guard), nor may a 64-bit id wrap a 32-bit uint.
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != s || uint64(uint(n)) != n {
		return 0, false
	}
	return uint(n), true
}

// parseUserID parses an OPTIONAL user ID for the token/audit sinks, where "" is the reserved "no user"
// sentinel (stored as key 0). A non-empty malformed ID also degrades to no-user rather than failing.
func parseUserID(s string) uint {
	if s == "" {
		return 0
	}
	n, _ := parseID(s)
	return n
}

// userIDStr projects a token/audit user key back to the public string, mapping the no-user key 0 to
// the reserved "" sentinel.
func userIDStr(id uint) string {
	if id == 0 {
		return ""
	}
	return idStr(id)
}

func view(u *user) *authx.AuthUser {
	return &authx.AuthUser{ID: idStr(u.id), Sub: u.sub, Email: u.email, Name: u.name, EmailVerified: u.emailVerified, Disabled: u.disabled, Banned: u.banned, BannedUntil: u.bannedUntil, BanReason: u.banReason, CreatedAt: u.createdAt, UpdatedAt: u.updatedAt}
}

func (s *Store) findByEmail(email string) *user {
	email = norm(email)
	for _, u := range s.users {
		if u.email == email {
			return u
		}
	}
	return nil
}

func (s *Store) findBySub(sub string) *user {
	for _, u := range s.users {
		if u.sub == sub {
			return u
		}
	}
	return nil
}

func (s *Store) UserByEmail(email string) (*authx.AuthUser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u := s.findByEmail(email); u != nil {
		return view(u), nil
	}
	return nil, authx.ErrNoUser
}

func (s *Store) UserBySub(sub string) (*authx.AuthUser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u := s.findBySub(sub); u != nil {
		return view(u), nil
	}
	return nil, authx.ErrNoUser
}

func (s *Store) CreateLocalUser(email, name string) (*authx.AuthUser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.findByEmail(email) != nil {
		return nil, authx.ErrEmailConflict
	}
	s.seq++
	now := time.Now()
	u := &user{id: s.seq, sub: "local:" + randID(), email: norm(email), name: name, createdAt: now, updatedAt: now}
	s.users[u.id] = u
	return view(u), nil
}

func (s *Store) SetEmailVerified(userID string, verified bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := parseID(userID)
	if !ok {
		return nil
	}
	if u := s.users[n]; u != nil {
		u.emailVerified = verified
		u.updatedAt = time.Now()
	}
	return nil
}

func (s *Store) EnsureWebauthnHandle(userID string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := parseID(userID)
	if !ok {
		return nil, authx.ErrNoUser
	}
	u := s.users[n]
	if u == nil {
		return nil, authx.ErrNoUser
	}
	if len(u.webauthnHandle) == 0 {
		h := make([]byte, 32)
		_, _ = rand.Read(h)
		u.webauthnHandle = h
	}
	return u.webauthnHandle, nil
}

func (s *Store) UserByWebauthnHandle(handle []byte) (*authx.AuthUser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if string(u.webauthnHandle) == string(handle) {
			return view(u), nil
		}
	}
	return nil, authx.ErrNoUser
}

func (s *Store) Passkeys(userID string) ([]authx.Passkey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := parseID(userID)
	if !ok {
		return nil, nil
	}
	var out []authx.Passkey
	for _, pk := range s.passkeys {
		if pk.userID == n {
			out = append(out, pk.p)
		}
	}
	return out, nil
}

func (s *Store) AddPasskey(userID string, p authx.Passkey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := parseID(userID)
	if !ok {
		return authx.ErrNoUser
	}
	// Reject a globally-duplicate credential ID (parity with gormstore's uniqueIndex on CredentialID).
	for _, pk := range s.passkeys {
		if string(pk.p.CredentialID) == string(p.CredentialID) {
			return errDuplicateCredential
		}
	}
	s.pkSeq++
	pkID := s.pkSeq
	p.ID = idStr(pkID)
	p.CreatedAt, p.LastUsedAt = time.Now(), time.Now()
	s.passkeys[pkID] = &passkey{p: p, userID: n}
	return nil
}

func (s *Store) TouchPasskey(credentialID []byte, signCount uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, pk := range s.passkeys {
		if string(pk.p.CredentialID) == string(credentialID) {
			if signCount > pk.p.SignCount { // sign counts are monotonic — never let a stale/replayed assertion regress it
				pk.p.SignCount = signCount
			}
			pk.p.LastUsedAt = time.Now()
		}
	}
	return nil
}

func (s *Store) RemovePasskey(userID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	uid, uok := parseID(userID)
	pid, pok := parseID(id)
	if !uok || !pok {
		return nil
	}
	if pk := s.passkeys[pid]; pk != nil && pk.userID == uid {
		delete(s.passkeys, pid)
	}
	return nil
}

func (s *Store) PasswordHash(userID string) (string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := parseID(userID)
	if !ok {
		return "", "", authx.ErrNoCredential
	}
	if pc, ok := s.passwords[n]; ok {
		return pc.hash, pc.algo, nil
	}
	return "", "", authx.ErrNoCredential
}

func (s *Store) SetPasswordHash(userID, hash, algo string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := parseID(userID)
	if !ok {
		return nil
	}
	if hash == "" { // removes the password (see authx.CredentialStore.SetPasswordHash)
		delete(s.passwords, n)
		return nil
	}
	s.passwords[n] = struct{ hash, algo string }{hash, algo}
	return nil
}

var _ authx.SignupStore = (*Store)(nil)
var _ authx.TokenRevoker = (*Store)(nil)

// DeleteTokens removes a user's unredeemed tokens of one purpose (authx.TokenRevoker).
func (s *Store) DeleteTokens(purpose, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := parseID(userID)
	if !ok {
		return nil
	}
	kept := s.tokens[:0]
	for _, t := range s.tokens {
		if t.purpose != purpose || t.userID != n || t.consumedAt != nil {
			kept = append(kept, t)
		}
	}
	s.tokens = kept
	return nil
}

// SetPasswordHashIfUnverified sets the password of an account whose email is not verified, and
// reports false (writing nothing) for a verified or missing one — one step under the store's lock.
func (s *Store) SetPasswordHashIfUnverified(userID, hash, algo string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := parseID(userID)
	u := s.users[n]
	if !ok || hash == "" || u == nil || u.emailVerified {
		return false, nil
	}
	s.passwords[n] = struct{ hash, algo string }{hash, algo}
	return true, nil
}

// VerifyEmailKeepingPassword marks the email verified and, in the same step, removes the account's
// password unless its stored hash is keepHash ("" keeps none).
func (s *Store) VerifyEmailKeepingPassword(userID, keepHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := parseID(userID)
	u := s.users[n]
	if !ok || u == nil {
		return authx.ErrNoUser
	}
	u.emailVerified = true
	u.updatedAt = time.Now()
	if pw, has := s.passwords[n]; has && (keepHash == "" || pw.hash != keepHash) {
		delete(s.passwords, n)
	}
	return nil
}

func (s *Store) UserByOAuth(provider, subject string) (*authx.AuthUser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if uid, ok := s.oauth[provider+"|"+subject]; ok {
		if u := s.users[uid]; u != nil {
			return view(u), nil
		}
	}
	return nil, authx.ErrNoUser
}

func (s *Store) LinkOAuth(userID, provider, subject, email string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := parseID(userID)
	if !ok {
		return nil
	}
	if _, exists := s.oauth[provider+"|"+subject]; !exists {
		s.oauth[provider+"|"+subject] = n
	}
	return nil
}

func (s *Store) CreateToken(purpose, userID, email string, tokenHash []byte, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Expired tokens go as new ones come (anyone can make some), and a hash is stored once, as with
	// gormstore's unique index: of two requests spending one passkey challenge, one gets an error.
	now := time.Now()
	s.tokens = slices.DeleteFunc(s.tokens, func(t *token) bool { return now.After(t.expiresAt) })
	for _, t := range s.tokens {
		if string(t.hash) == string(tokenHash) {
			return errors.New("memory: token already exists")
		}
	}
	// userID "" (or any non-user id) is the reserved "no user" sentinel — stored as key 0, not a miss.
	s.tokens = append(s.tokens, &token{purpose: purpose, userID: parseUserID(userID), email: norm(email), hash: tokenHash, expiresAt: expiresAt})
	return nil
}

func (s *Store) ConsumeToken(purpose string, tokenHash []byte) (*authx.TokenClaim, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tokens {
		if t.purpose == purpose && string(t.hash) == string(tokenHash) {
			if t.consumedAt != nil || time.Now().After(t.expiresAt) {
				return nil, authx.ErrTokenInvalid
			}
			now := time.Now()
			t.consumedAt = &now
			return &authx.TokenClaim{UserID: userIDStr(t.userID), Email: t.email}, nil
		}
	}
	return nil, authx.ErrTokenInvalid
}

func (s *Store) SetEmail(userID, newEmail string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := parseID(userID)
	if !ok {
		return nil
	}
	ne := norm(newEmail)
	for _, u := range s.users {
		if u.email == ne && u.id != n {
			return authx.ErrEmailConflict
		}
	}
	if u := s.users[n]; u != nil {
		u.email = ne
		u.emailVerified = true
		u.updatedAt = time.Now()
	}
	return nil
}

// DeleteUser hard-deletes the user + everything keyed to it, drops its email OTPs, and anonymizes its
// audit rows' email (parity with gormstore's GDPR-erasure behavior). Idempotent.
func (s *Store) DeleteUser(userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := parseID(userID)
	if !ok {
		return nil // idempotent: an ID that can't exist is already gone
	}
	email, sub := "", ""
	if u := s.users[n]; u != nil {
		email, sub = u.email, u.sub
	}
	s.deleteUserCascadeLocked(n)
	if sub != "" {
		s.deleteOAuthSubjectLocked(sub) // the embedded OAuth provider's grants, tokens and requests
	}
	if email != "" {
		for k := range s.otps {
			if strings.HasSuffix(k, "|"+email) {
				delete(s.otps, k)
			}
		}
		// GDPR parity: pending org invites addressed to the erased user's email carry PII too.
		for iid, rec := range s.orgInvites {
			if rec.inv.Email == email {
				delete(s.orgInvites, iid)
			}
		}
	}
	// Anonymize by userID (matching gormstore's key), so audit rows written under a since-changed email
	// are still scrubbed. memory never stores an IP, so there is nothing else to clear.
	for _, a := range s.audits {
		if a.userID == n {
			a.email = ""
		}
	}
	return nil
}

func (s *Store) RenamePasskey(userID, id, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	uid, uok := parseID(userID)
	pid, pok := parseID(id)
	if !uok || !pok {
		return nil
	}
	if pk := s.passkeys[pid]; pk != nil && pk.userID == uid {
		pk.p.Name = name
	}
	return nil
}

func (s *Store) UnlinkOAuth(userID, provider string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := parseID(userID)
	if !ok {
		return nil
	}
	for k, uid := range s.oauth {
		if uid == n && strings.HasPrefix(k, provider+"|") {
			delete(s.oauth, k)
		}
	}
	return nil
}

func (s *Store) OAuthIdentities(userID string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := parseID(userID)
	if !ok {
		return nil, nil
	}
	seen := map[string]bool{}
	var out []string
	for k, uid := range s.oauth {
		if uid != n {
			continue
		}
		if i := strings.IndexByte(k, '|'); i > 0 {
			if p := k[:i]; !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

func (s *Store) CreateEmailOTP(purpose, email string, codeHash []byte, expiresAt time.Time, maxAttempts int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.otps[purpose+"|"+norm(email)] = &emailOTP{codeHash: codeHash, maxAttempts: maxAttempts, expiresAt: expiresAt}
	return nil
}

func (s *Store) VerifyEmailOTP(purpose, email string, codeHash []byte) (*authx.TokenClaim, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := purpose + "|" + norm(email)
	o := s.otps[key]
	if o == nil {
		return nil, authx.ErrTokenInvalid
	}
	if time.Now().After(o.expiresAt) {
		delete(s.otps, key)
		return nil, authx.ErrTokenInvalid
	}
	match := subtle.ConstantTimeCompare(o.codeHash, codeHash) == 1
	last := o.attempts+1 >= o.maxAttempts
	if match || last {
		delete(s.otps, key)
		if !match {
			return nil, authx.ErrTokenInvalid
		}
		return &authx.TokenClaim{Email: norm(email)}, nil
	}
	o.attempts++
	return nil, authx.ErrTokenInvalid
}

func (s *Store) PeekToken(purpose string, tokenHash []byte) (*authx.TokenClaim, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tokens {
		if t.purpose == purpose && string(t.hash) == string(tokenHash) {
			if t.consumedAt != nil || time.Now().After(t.expiresAt) {
				return nil, authx.ErrTokenInvalid
			}
			return &authx.TokenClaim{UserID: userIDStr(t.userID), Email: t.email}, nil
		}
	}
	return nil, authx.ErrTokenInvalid
}

func (s *Store) RecordAudit(userID, email, ip, method, event string, success bool, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// userID "" (or any non-user id) records an unlinked audit row (key 0) — a failed login before
	// the account is resolved, per the CredentialStore contract.
	s.audits = append(s.audits, &audit{userID: parseUserID(userID), email: norm(email), method: method, success: success, createdAt: time.Now()})
}

func (s *Store) RecentFailures(email string, since time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, a := range s.audits {
		if a.email == norm(email) && !a.success && !a.createdAt.Before(since) {
			n++
		}
	}
	return n, nil
}

// RecentMethodFailures counts failed attempts of one method since a time: a user's, or with no userID
// an email address's (authx.FailureCounter).
func (s *Store) RecentMethodFailures(userID, email, method string, since time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	uid := parseUserID(userID)
	if userID != "" && uid == 0 {
		return 0, nil
	}
	n := 0
	for _, a := range s.audits {
		who := a.email == norm(email)
		if userID != "" {
			who = a.userID == uid
		}
		if who && a.method == method && !a.success && !a.createdAt.Before(since) {
			n++
		}
	}
	return n, nil
}

// Authorizer returns an authx.Authorizer that upserts identities with the safe linking rule.
func (s *Store) Authorizer() authx.Authorizer { return &authorizer{s} }

type authorizer struct{ s *Store }

func (a *authorizer) Authorize(_ context.Context, id authx.Identity) (string, error) {
	email := id.Email
	if id.Local { // the stored address, read earlier: writing it back could undo an email change
		email = ""
	}
	_, err := a.s.UpsertUserOnLogin(id.Subject, email, id.Name, id.EmailVerified)
	return "", err
}

// UpsertUserOnLogin applies the same safe account-linking rule as gormstore: adopt an existing
// email row only if it's a bootstrap placeholder or already verified; an unverified, non-bootstrap
// squatter yields ErrEmailConflict (no takeover).
func (s *Store) UpsertUserOnLogin(sub, email, name string, emailVerified bool) (*authx.AuthUser, error) {
	return s.upsertUser(sub, email, name, emailVerified, false)
}

// upsertUser is UpsertUserOnLogin, and UpsertExternalUser when provisioned: a provisioning source
// (SCIM, LDAP) that moves an account to another address hands it to whoever holds that mailbox, so
// nothing that signs in comes along (resetSignInLocked). (Mirrors gormstore.)
func (s *Store) upsertUser(sub, email, name string, emailVerified, provisioned bool) (*authx.AuthUser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	email = norm(email)
	if u := s.findBySub(sub); u != nil {
		switch {
		case email == "": // an identity that asserts no address leaves the stored one alone
		case email != u.email:
			// Uphold the one-user-per-email invariant gormstore enforces with a unique index: refuse
			// to move this row onto an email another row already owns.
			if other := s.findByEmail(email); other != nil && other.id != u.id {
				return nil, authx.ErrEmailConflict
			}
			if provisioned {
				s.resetSignInLocked(u)
			}
			// A new address is exactly as verified as this assertion proves — verification of the
			// old one doesn't carry over.
			u.email, u.emailVerified = email, emailVerified
		case emailVerified:
			u.emailVerified = true
		}
		if name != "" { // an identity that asserts no name leaves the stored one alone (Apple sends it once)
			u.name = name
		}
		return view(u), nil
	}
	// No address, no account to link: an empty email never matches another row.
	if existing := s.findByEmail(email); email != "" && existing != nil {
		bootstrap := strings.HasPrefix(existing.sub, "bootstrap:")
		if bootstrap || existing.emailVerified {
			// Rebind a verified row to a new subject only when THIS login proved the email; an
			// unproven login must not seize a verified account. Bootstrap rows are operator-seeded
			// and safe to claim on first login. (Mirrors gormstore.)
			if !bootstrap && !emailVerified {
				return nil, authx.ErrEmailConflict
			}
			s.moveSubjectLocked(existing.sub, sub)
			existing.sub = sub
			if name != "" {
				existing.name = name
			}
			if emailVerified {
				existing.emailVerified = true
			}
			if bootstrap { // a placeholder's claimant gets no credential someone else put on it
				delete(s.passwords, existing.id)
			}
			return view(existing), nil
		}
		// Unverified, non-bootstrap squatter: a verified incoming login reclaims the email
		// (delete the squatter + its credentials); an unproven one is refused.
		if !emailVerified {
			return nil, authx.ErrEmailConflict
		}
		s.deleteOAuthSubjectLocked(existing.sub) // as DeleteUser does: its grants don't outlive it
		s.deleteUserCascadeLocked(existing.id)
	}
	s.seq++
	u := &user{id: s.seq, sub: sub, email: email, name: name, emailVerified: emailVerified, createdAt: time.Now(), updatedAt: time.Now()}
	s.users[u.id] = u
	return view(u), nil
}

// resetSignInLocked removes everything that signs in to u and ends what is signed in: the password,
// passkeys, linked identities, second factor, pending tokens, sessions, and the OAuth provider's
// grants. The account itself — its memberships, its id — stays. For an account a provisioning source
// moved to another address (see upsertUser). Caller holds s.mu.
func (s *Store) resetSignInLocked(u *user) {
	s.revokeUserSessionsLocked(u.id)
	s.deleteOAuthSubjectLocked(u.sub)
	delete(s.passwords, u.id)
	delete(s.totp, u.id)
	delete(s.recovery, u.id)
	for pkid, pk := range s.passkeys {
		if pk.userID == u.id {
			delete(s.passkeys, pkid)
		}
	}
	for k, uid := range s.oauth {
		if uid == u.id {
			delete(s.oauth, k)
		}
	}
	kept := s.tokens[:0]
	for _, t := range s.tokens {
		if t.userID != u.id {
			kept = append(kept, t)
		}
	}
	s.tokens = kept
}

// deleteUserCascadeLocked removes a user + everything keyed to it. Caller holds s.mu.
func (s *Store) deleteUserCascadeLocked(id uint) {
	s.revokeUserSessionsLocked(id) // before the row goes: sessions are matched by its subject too
	delete(s.users, id)
	delete(s.passwords, id)
	delete(s.memberships, id)
	delete(s.totp, id)
	delete(s.recovery, id)
	for _, members := range s.orgMembers { // org memberships die with the user (GDPR cascade parity)
		delete(members, id)
	}
	for pkid, pk := range s.passkeys {
		if pk.userID == id {
			delete(s.passkeys, pkid)
		}
	}
	for k, uid := range s.oauth {
		if uid == id {
			delete(s.oauth, k)
		}
	}
	kept := s.tokens[:0]
	for _, t := range s.tokens {
		if t.userID != id {
			kept = append(kept, t)
		}
	}
	s.tokens = kept
}

// revokeUserSessionsLocked tombstones (never deletes: an absent SID reads as "not revoked") every
// session of a user — recorded under their id, or under their subject (an OIDC session records no id).
// Caller holds s.mu.
func (s *Store) revokeUserSessionsLocked(id uint) {
	sub := ""
	if u := s.users[id]; u != nil {
		sub = u.sub
	}
	for _, r := range s.sessions {
		if r.rec.UserID == idStr(id) || (sub != "" && r.rec.Subject == sub) {
			r.revoked = true
		}
	}
}

// moveSubjectLocked re-keys a user's sessions and OAuth provider records from an old subject to the
// new one their account was rebound to, so revoking or listing by the account's subject still finds
// them. Caller holds s.mu.
func (s *Store) moveSubjectLocked(from, to string) {
	if from == "" || from == to {
		return
	}
	for _, r := range s.sessions {
		if r.rec.Subject == from {
			r.rec.Subject = to
		}
	}
	for _, g := range s.oauthGrants {
		if g.Subject == from {
			g.Subject = to
		}
	}
	for _, t := range s.oauthAccess {
		if t.Subject == from {
			t.Subject = to
		}
	}
	for _, t := range s.oauthRefresh {
		if t.Subject == from {
			t.Subject = to
		}
	}
	for _, r := range s.oauthRequests {
		if r.Subject == from {
			r.Subject = to
		}
	}
}
