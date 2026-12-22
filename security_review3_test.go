package authx_test

// Regression tests for the third review (of v0.18.1).

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	authx "github.com/alex-savin/go-auth-x"
	"github.com/alex-savin/go-auth-x/internal/teststore"
)

const ownerMail = "owner@example.com"

// Whoever creates the account at OWNER_EMAIL is the owner, so an API key can't: not when there is
// none yet, and not by deleting one that isn't verified. Nor can it sign the owner out.
func TestAPIKeyCannotBecomeOrSignOutTheOwner(t *testing.T) {
	create := map[string]any{"email": "Owner@Example.com", "password": "attacker-pass-phrase-9", "emailVerified": true}

	a, s, _ := newTestAuth(t)
	k := keyClient(t, a, globalKey(t, s, "adm", "admin"))
	if w := k.do("POST", "/auth/admin/users", create); w.Code != http.StatusForbidden {
		t.Fatalf("a key creating the owner = %d %s", w.Code, w.Body.String())
	}
	if w := k.do("POST", "/auth/admin/users", map[string]any{"email": "someone@example.com"}); w.Code != http.StatusOK {
		t.Fatalf("a key creating another user = %d %s", w.Code, w.Body.String())
	}

	o := seedUser(t, s, ownerMail, "owner-password-1", false)
	for _, r := range []struct {
		method, path string
		body         any
	}{
		{"DELETE", "", nil},
		{"POST", "/password", map[string]any{"password": "attacker-pass-phrase-9"}},
		{"POST", "/sessions/revoke", nil},
	} {
		if w := k.do(r.method, "/auth/admin/users/"+o.ID+r.path, r.body); w.Code != http.StatusForbidden {
			t.Fatalf("%s %s on an unverified owner = %d", r.method, r.path, w.Code)
		}
	}

	_ = s.SetEmailVerified(o.ID, true)
	c := newClient(t, a)
	c.login(ownerMail, "owner-password-1")
	if w := k.do("POST", "/auth/admin/users/"+o.ID+"/sessions/revoke", nil); w.Code != http.StatusForbidden {
		t.Fatalf("a key signing the owner out = %d", w.Code)
	}
	if decode(t, c.do("GET", "/auth/me", nil))["authenticated"] != true {
		t.Fatal("the owner was signed out")
	}
	if w := c.do("POST", "/auth/admin/users/"+o.ID+"/sessions/revoke", nil); w.Code != http.StatusOK {
		t.Fatalf("the owner signing themselves out = %d", w.Code)
	}
}

// A key mints a key in its own groups only; a root key in any.
func TestAPIKeyMintsNoGroupItLacks(t *testing.T) {
	a, s, _ := newTestAuth(t)
	raw := "axk_grouped_0123456789"
	h := sha256.Sum256([]byte(raw))
	if _, err := s.CreateAPIKey("grouped", []string{"support"}, []string{"admin", "app"}, raw[:12], h[:], nil); err != nil {
		t.Fatal(err)
	}
	mint := func(key, group string) int {
		return keyClient(t, a, key).do("POST", "/auth/admin/apikeys", map[string]any{"name": "n", "scopes": []string{"app"}, "groups": []string{group}}).Code
	}
	if code := mint(raw, "finance"); code != http.StatusForbidden {
		t.Fatalf("minting a group it lacks = %d", code)
	}
	if code := mint(raw, "support"); code != http.StatusOK {
		t.Fatalf("minting its own group = %d", code)
	}
	if code := mint(globalKey(t, s, "root", "*"), "finance"); code != http.StatusOK {
		t.Fatalf("a root key minting any group = %d", code)
	}
}

// flakySessions fails to revoke while down.
type flakySessions struct {
	*teststore.Store
	down atomic.Bool
}

func (f *flakySessions) RevokeAllForUser(sub string) error {
	if f.down.Load() {
		return errStoreDown
	}
	return f.Store.RevokeAllForUser(sub)
}

func (f *flakySessions) RevokeSession(sid string) error {
	if f.down.Load() {
		return errStoreDown
	}
	return f.Store.RevokeSession(sid)
}

// Taking an account back is never reported done while its sessions may still be live.
func TestFailedRevocationIsReported(t *testing.T) {
	a, s, _ := newTestAuth(t)
	fs := &flakySessions{Store: s}
	a.SetSessionStore(fs)
	seedUser(t, s, ownerMail, "owner-password-1", true)
	u := seedUser(t, s, "v@x.com", "stolen-password-1", true)
	owner, thief := newClient(t, a), newClient(t, a)
	owner.login(ownerMail, "owner-password-1")
	thief.login("v@x.com", "stolen-password-1")
	own := newClient(t, a)
	own.login("v@x.com", "stolen-password-1")

	reset := func(token string) *httptest.ResponseRecorder {
		t.Helper()
		h := sha256.Sum256([]byte(token))
		if err := s.CreateToken("password_reset", u.ID, "v@x.com", h[:], time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return newClient(t, a).do("POST", "/auth/password/reset/confirm", map[string]any{"token": token, "password": "a-brand-new-phrase-7"})
	}
	fs.down.Store(true)
	path := "/auth/admin/users/" + u.ID
	for name, do := range map[string]func() *httptest.ResponseRecorder{
		"reset":        func() *httptest.ResponseRecorder { return reset("one") },
		"admin revoke": func() *httptest.ResponseRecorder { return owner.do("POST", path+"/sessions/revoke", nil) },
		"admin disable": func() *httptest.ResponseRecorder {
			return owner.do("POST", path+"/disabled", map[string]any{"disabled": true})
		},
		"admin ban": func() *httptest.ResponseRecorder {
			return owner.do("POST", path+"/ban", map[string]any{"banned": true})
		},
		"admin delete": func() *httptest.ResponseRecorder { return owner.do("DELETE", path, nil) },
		"admin password": func() *httptest.ResponseRecorder {
			return owner.do("POST", path+"/password", map[string]any{"password": "another-new-phrase-8"})
		},
	} {
		if w := do(); w.Code != http.StatusInternalServerError {
			t.Errorf("%s with a failing session store = %d %s", name, w.Code, w.Body.String())
		}
	}
	if _, err := s.UserByEmail("v@x.com"); err != nil {
		t.Fatal("the user was deleted though their sessions could not be ended: a retry couldn't find them")
	}
	_ = s.SetUserDisabled(u.ID, false)
	_ = s.SetUserBan(u.ID, false, nil, "")

	fs.down.Store(false)
	again := newClient(t, a)
	if w := reset("two"); w.Code != http.StatusOK {
		t.Fatalf("reset = %d %s", w.Code, w.Body.String())
	}
	if decode(t, thief.do("GET", "/auth/me", nil))["authenticated"] == true {
		t.Fatal("the reset left the thief signed in")
	}
	again.login("v@x.com", "a-brand-new-phrase-7")
	fs.down.Store(true)
	other := newClient(t, a)
	other.login("v@x.com", "a-brand-new-phrase-7")
	if w := again.do("POST", "/auth/api/account/password", map[string]any{"current": "a-brand-new-phrase-7", "new": "yet-another-phrase-6"}); w.Code != http.StatusInternalServerError {
		t.Fatalf("password change = %d %s", w.Code, w.Body.String())
	}
}

// Without a SessionStore a disabled user still holds a valid cookie: it opens no organization.
func TestDisabledUserKeepsNoOrgAccess(t *testing.T) {
	a, s, _ := newOrgAuth(t)
	a.SetSessionStore(nil)
	u := seedUser(t, s, "m@x.com", "member-password-1", true)
	org := seedOrg(t, s, "acme", map[string]string{u.ID: authx.OrgRoleAdmin})
	g, err := s.CreateOrgGroup(org.ID, "eng", "")
	if err != nil {
		t.Fatal(err)
	}
	_ = s.AddUserToGroup(u.ID, g.ID)
	staff, _ := s.CreateGroup("staff", "")
	_ = s.AddUserToGroup(u.ID, staff.ID)
	c := newClient(t, a)
	c.login("m@x.com", "member-password-1")

	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	gate := func(mw func(http.Handler) http.Handler) int {
		r := httptest.NewRequest("GET", "/api/x", nil)
		for n, v := range c.cookies {
			r.AddCookie(&http.Cookie{Name: n, Value: v})
		}
		w := httptest.NewRecorder()
		a.GateHTTP(mw(inner)).ServeHTTP(w, r)
		return w.Code
	}
	check := func(allowed bool) {
		t.Helper()
		got := map[string]int{
			"GET /auth/orgs":         c.do("GET", "/auth/orgs", nil).Code,
			"GET /auth/org/members":  c.do("GET", "/auth/org/members", nil).Code,
			"POST /auth/org/invites": c.do("POST", "/auth/org/invites", map[string]any{"email": "friend@x.com", "role": "member"}).Code,
			"RequireOrgHTTP":         gate(a.RequireOrgHTTP()),
			"RequireOrgGroupsHTTP":   gate(a.RequireOrgGroupsHTTP("eng")),
			"RequireGroupsHTTP":      gate(a.RequireGroupsHTTP("staff")),
		}
		for name, code := range got {
			if (code == http.StatusOK) != allowed {
				t.Errorf("%s = %d, allowed should be %v", name, code, allowed)
			}
		}
	}
	check(true)
	_ = s.SetUserDisabled(u.ID, true)
	check(false)
	_ = s.SetUserDisabled(u.ID, false)
	_ = s.SetUserBan(u.ID, true, nil, "")
	check(false)
}

// A passkey sign-in anyone can start stores its spent challenge: one address may finish only so many.
func TestPasskeySignInIsThrottled(t *testing.T) {
	a, _, _ := newTestAuth(t)
	finish := func(remote string) int {
		c := newClient(t, a)
		c.remote = remote
		c.do("POST", "/auth/webauthn/login/begin", nil)
		return c.do("POST", "/auth/webauthn/login/finish", map[string]any{"id": "AAAA"}).Code
	}
	refused := 0
	for range 50 {
		if finish("203.0.113.9") == http.StatusTooManyRequests {
			refused++
		}
	}
	if refused == 0 || refused == 50 {
		t.Fatalf("%d of 50 attempts from one address were refused", refused)
	}
	if code := finish("203.0.113.10"); code == http.StatusTooManyRequests {
		t.Fatal("another address was refused too")
	}
}

// Changing the password, and signing out the other sessions, end the grants given to OAuth clients:
// whoever the account is protected from may have connected one.
func TestPasswordChangeAndSignOutOthersEndGrants(t *testing.T) {
	a, s, _ := newTestAuth(t)
	u := seedUser(t, s, "u@x.com", "correct-horse-battery", true)
	c := newClient(t, a)
	c.login("u@x.com", "correct-horse-battery")
	grant := func(id string) {
		t.Helper()
		if err := s.CreateOAuthGrant(&authx.OAuthGrant{ID: id, ClientID: "c", Subject: u.Sub, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	ended := func(id string) bool {
		g, err := s.OAuthGrant(id)
		return err != nil || g.RevokedAt != nil
	}
	grant("one")
	if w := c.do("POST", "/auth/api/account/password", map[string]any{"current": "correct-horse-battery", "new": "another-horse-battery"}); w.Code != http.StatusOK || !ended("one") {
		t.Fatalf("password change = %d, grant ended = %v", w.Code, ended("one"))
	}
	grant("two")
	if w := c.do("POST", "/auth/api/sessions/revoke-others", nil); w.Code != http.StatusOK || !ended("two") {
		t.Fatalf("sign out others = %d %s, grant ended = %v", w.Code, w.Body.String(), ended("two"))
	}
	if decode(t, c.do("GET", "/auth/me", nil))["authenticated"] != true {
		t.Fatal("this session ended too")
	}
}

// A user is told by email when their sign-in changes — at a verified address, unless turned off.
func TestSecurityNotices(t *testing.T) {
	change := func(t *testing.T, mod func(*authx.Config)) *capMailer {
		a, s, m := newTestAuthWith(t, mod)
		seedUser(t, s, "u@x.com", "correct-horse-battery", true)
		c := newClient(t, a)
		c.login("u@x.com", "correct-horse-battery")
		if w := c.do("POST", "/auth/api/account/password", map[string]any{"current": "correct-horse-battery", "new": "another-horse-battery"}); w.Code != http.StatusOK {
			t.Fatalf("password change = %d", w.Code)
		}
		return m
	}
	msg := change(t, nil).waitFor(t, "Your password was changed")
	if msg.to != "u@x.com" || strings.Contains(msg.text, "another-horse") {
		t.Fatalf("notice = %+v", msg)
	}
	m := change(t, func(c *authx.Config) { c.DisableSecurityNotices = true })
	time.Sleep(50 * time.Millisecond)
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.msgs) != 0 {
		t.Fatalf("notices are off, yet %+v was sent", m.msgs)
	}
}

// racingSignup has a signup for the address land right after an account is created there, or right
// after a password is set: the moments between a mailbox proof's writes.
type racingSignup struct{ *teststore.Store }

func (r racingSignup) signup(userID string) {
	_, _ = r.Store.SetPasswordHashIfUnverified(userID, "attacker", "bcrypt")
}

func (r racingSignup) CreateLocalUser(email, name string) (*authx.AuthUser, error) {
	u, err := r.Store.CreateLocalUser(email, name)
	if err == nil {
		r.signup(u.ID)
	}
	return u, err
}

func (r racingSignup) SetPasswordHash(userID, hash, algo string) error {
	err := r.Store.SetPasswordHash(userID, hash, algo)
	r.signup(userID)
	return err
}

// A password a signup sets while the address's owner proves it — by a provider, or a reset link —
// never stays on the account.
func TestConcurrentSignupLeavesNoPassword(t *testing.T) {
	t.Run("social sign-in", func(t *testing.T) {
		idp := newFakeIdP(t)
		a, s := newSocialAuth(t, idp, "gitlab")
		a.SetCredentialStore(racingSignup{s})
		if w := idp.socialSignIn(t, newClient(t, a), "gitlab", jwt.MapClaims{"sub": "gl-1", "email": "new@x.com", "email_verified": true}); w.Code != http.StatusFound {
			t.Fatalf("sign-in = %d %s", w.Code, w.Body.String())
		}
		u, err := s.UserByOAuth("gitlab", "gl-1")
		if err != nil || !u.EmailVerified {
			t.Fatalf("user = %+v, %v", u, err)
		}
		if h, _, err := s.PasswordHash(u.ID); err == nil && h != "" {
			t.Fatalf("a signup's password stayed on the account: %q", h)
		}
	})
	t.Run("password reset", func(t *testing.T) {
		a, s, _ := newTestAuth(t)
		a.SetCredentialStore(racingSignup{s})
		u := seedUser(t, s, "v@x.com", "", false)
		h := sha256.Sum256([]byte("tok"))
		_ = s.CreateToken("password_reset", u.ID, "v@x.com", h[:], time.Now().Add(time.Hour))
		if w := newClient(t, a).do("POST", "/auth/password/reset/confirm", map[string]any{"token": "tok", "password": "a-brand-new-phrase-7"}); w.Code != http.StatusOK {
			t.Fatalf("reset = %d %s", w.Code, w.Body.String())
		}
		newClient(t, a).login("v@x.com", "a-brand-new-phrase-7")
	})
}
