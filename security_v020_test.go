package authx_test

// Sessions without a SessionStore, a SessionStore that fails, and guessing six-digit codes over a day.

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	authx "github.com/alex-savin/go-auth-x"
	"github.com/alex-savin/go-auth-x/internal/teststore"
)

// gateCode is what GateHTTP answers this client for one of the app's own API routes.
func gateCode(a *authx.Authenticator, c *client) int {
	h := a.GateHTTP(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	r := httptest.NewRequest("GET", "/api/notes", nil)
	for k, v := range c.cookies {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

// statelessAuth is newTestAuth without a SessionStore.
func statelessAuth(t *testing.T) (*authx.Authenticator, *teststore.Store) {
	t.Helper()
	a, s, _ := newTestAuth(t)
	a.SetSessionStore(nil)
	return a, s
}

func TestStatelessSessionEndsWithTheAccount(t *testing.T) {
	const mail, pw = "u@example.com", "user-password-1"
	for name, end := range map[string]func(*testing.T, *authx.Authenticator, *teststore.Store, *authx.AuthUser){
		"disabled": func(t *testing.T, _ *authx.Authenticator, s *teststore.Store, u *authx.AuthUser) {
			_ = s.SetUserDisabled(u.ID, true)
		},
		"banned": func(t *testing.T, _ *authx.Authenticator, s *teststore.Store, u *authx.AuthUser) {
			_ = s.SetUserBan(u.ID, true, nil, "")
		},
		"deleted": func(t *testing.T, _ *authx.Authenticator, s *teststore.Store, u *authx.AuthUser) {
			_ = s.DeleteUser(u.ID)
		},
		"password set by an operator": func(t *testing.T, a *authx.Authenticator, s *teststore.Store, u *authx.AuthUser) {
			k := keyClient(t, a, globalKey(t, s, "adm", "admin"))
			if w := k.do("POST", "/auth/admin/users/"+u.ID+"/password", map[string]any{"password": "another-pass-phrase-7"}); w.Code != http.StatusOK {
				t.Fatalf("set password = %d %s", w.Code, w.Body.String())
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, s := statelessAuth(t)
			u := seedUser(t, s, mail, pw, true)
			seedUser(t, s, "other@example.com", pw, true)
			c, other := newClient(t, a), newClient(t, a)
			c.login(mail, pw)
			other.login("other@example.com", pw)
			if code := gateCode(a, c); code != http.StatusOK {
				t.Fatalf("a live session = %d", code)
			}
			end(t, a, s, u)
			if code := gateCode(a, c); code != http.StatusUnauthorized {
				t.Fatalf("the ended account's session = %d, want 401", code)
			}
			if decode(t, c.do("GET", "/auth/me", nil))["authenticated"] == true {
				t.Fatal("/auth/me still says signed in")
			}
			if code := gateCode(a, other); code != http.StatusOK {
				t.Fatalf("another user's session = %d", code)
			}
		})
	}
}

// Changing the password ends the user's other sessions and keeps the one it was changed in.
func TestStatelessPasswordChangeKeepsThisSession(t *testing.T) {
	a, s := statelessAuth(t)
	seedUser(t, s, "u@example.com", "user-password-1", true)
	here, there := newClient(t, a), newClient(t, a)
	here.login("u@example.com", "user-password-1")
	there.login("u@example.com", "user-password-1")
	w := here.do("POST", "/auth/api/account/password", map[string]any{"current": "user-password-1", "new": "another-pass-phrase-7"})
	if w.Code != http.StatusOK {
		t.Fatalf("change = %d %s", w.Code, w.Body.String())
	}
	if h, o := gateCode(a, here), gateCode(a, there); h != http.StatusOK || o != http.StatusUnauthorized {
		t.Fatalf("this session = %d (want 200), the other = %d (want 401)", h, o)
	}
}

func TestStatelessWarning(t *testing.T) {
	var buf bytes.Buffer
	a, s, _ := newTestAuthWith(t, func(c *authx.Config) { c.Logger = slog.New(slog.NewTextHandler(&buf, nil)) })
	a.Handler()
	if strings.Contains(buf.String(), "no SessionStore") {
		t.Fatal("warned with a SessionStore set")
	}
	a.SetSessionStore(nil)
	a.Handler()
	a.Handler()
	if n := strings.Count(buf.String(), "no SessionStore"); n != 1 {
		t.Fatalf("warned %d times, want once", n)
	}
	a.SetSessionStore(s)
}

// flakyRevoked fails its first `failures` IsRevoked calls (all, when negative).
type flakyRevoked struct {
	*teststore.Store
	failures atomic.Int64
}

func (f *flakyRevoked) IsRevoked(sid string) (bool, error) {
	if n := f.failures.Load(); n != 0 {
		if n > 0 {
			f.failures.Add(-1)
		}
		return false, errors.New("store down")
	}
	return f.Store.IsRevoked(sid)
}

func TestSessionStoreFailure(t *testing.T) {
	for _, strict := range []bool{false, true} {
		var buf bytes.Buffer
		a, s, _ := newTestAuthWith(t, func(c *authx.Config) {
			c.StrictSessions = strict
			c.Logger = slog.New(slog.NewTextHandler(&buf, nil))
		})
		f := &flakyRevoked{Store: s}
		a.SetSessionStore(f)
		u := seedUser(t, s, "u@example.com", "user-password-1", true)
		c := newClient(t, a)
		c.login("u@example.com", "user-password-1")

		f.failures.Store(1)
		_ = s.RevokeAllForUser(u.Sub)
		if code := gateCode(a, c); code != http.StatusUnauthorized {
			t.Fatalf("strict=%v: a revoked session after one failed check = %d, want 401 from the retry", strict, code)
		}
		if strings.Contains(buf.String(), "could not check") {
			t.Fatal("a check that the retry answered was logged as failed")
		}

		f.failures.Store(-1)
		want := http.StatusOK
		if strict {
			want = http.StatusUnauthorized
		}
		for range 3 {
			if code := gateCode(a, c); code != want {
				t.Fatalf("strict=%v: during an outage = %d, want %d", strict, code, want)
			}
		}
		if n := strings.Count(buf.String(), "could not check"); n != 1 {
			t.Fatalf("strict=%v: an outage was logged %d times, want once a minute", strict, n)
		}
	}
}

// allowAll takes the short-term rate limits out of the way: what is tested here holds beyond them.
type allowAll struct{}

func (allowAll) Allow(string) bool { return true }

func TestTwoFactorGuessingIsCappedOverADay(t *testing.T) {
	a, s, m := newTestAuth(t)
	a.SetRateLimiters(allowAll{}, allowAll{})
	u := seedUser(t, s, "u@example.com", "user-password-1", true)
	c := newClient(t, a)
	c.login("u@example.com", "user-password-1")
	c.reauth("user-password-1")
	secret, recovery := enrollTOTP(t, c)
	other := seedUser(t, s, "other@example.com", "user-password-1", true)

	thief := newClient(t, a)
	guess := func(code string) int {
		// The password step, straight to the second: failed codes count against the password too.
		return thief.do("POST", "/auth/2fa/verify", map[string]any{"code": code}).Code
	}
	thief.login("u@example.com", "user-password-1")
	wrong := "000000"
	for _, at := range []time.Duration{0, -30 * time.Second, 30 * time.Second} {
		if totpCode(secret, time.Now().Add(at)) == wrong {
			wrong = "111111"
		}
	}
	for i := range 30 {
		if code := guess(wrong); code != http.StatusUnauthorized {
			t.Fatalf("wrong code %d = %d, want 401", i+1, code)
		}
		if i+1 == 10 {
			m.waitFor(t, "Wrong two-factor codes")
		}
	}
	// Even the right code is not looked at now. (The next step's: enrolling spent this one.)
	if code := guess(totpCode(secret, time.Now())); code != http.StatusTooManyRequests {
		t.Fatalf("a code past the cap = %d, want 429", code)
	}
	// The same cap holds wherever a code is taken, for this user only.
	if w := c.do("POST", "/auth/reauth", map[string]any{"code": wrong}); w.Code != http.StatusTooManyRequests {
		t.Fatalf("reauth past the cap = %d", w.Code)
	}
	if w := c.do("POST", "/auth/2fa/disable", map[string]any{"code": wrong}); w.Code != http.StatusTooManyRequests {
		t.Fatalf("disable past the cap = %d", w.Code)
	}
	since := time.Now().Add(-time.Hour)
	if n, err := s.RecentMethodFailures(u.ID, "", "2fa", since); err != nil || n != 30 {
		t.Fatalf("recorded failures = %d %v, want 30: refused tries are not guesses", n, err)
	}
	if n, _ := s.RecentMethodFailures(other.ID, "", "2fa", since); n != 0 {
		t.Fatalf("another user's failures = %d", n)
	}
	// The user is not locked out: a recovery code still signs in.
	if code := guess(recovery[0].(string)); code != http.StatusOK {
		t.Fatalf("a recovery code past the cap = %d, want 200", code)
	}
}

func TestEmailCodesGetLongerUnderGuessing(t *testing.T) {
	a, s, m := newTestAuth(t)
	a.SetRateLimiters(allowAll{}, allowAll{})
	seedUser(t, s, "u@example.com", "", true)
	c := newClient(t, a)
	codeRe := regexp.MustCompile(`sign-in code is (\d+)`)
	send := func() string {
		t.Helper()
		m.mu.Lock()
		m.msgs = nil
		m.mu.Unlock()
		c.do("POST", "/auth/email-otp/send", map[string]any{"email": "u@example.com"})
		return codeRe.FindStringSubmatch(m.waitFor(t, "sign-in code is").text)[1]
	}
	verify := func(mail, code string) int {
		return c.do("POST", "/auth/email-otp/verify", map[string]any{"email": mail, "code": code}).Code
	}
	if code := send(); len(code) != 6 {
		t.Fatalf("a code normally has 6 digits, got %q", code)
	}
	for i := range 30 {
		// An address with an account and one without answer alike throughout.
		if x, y := verify("u@example.com", "nope"), verify("nobody@example.com", "nope"); x != http.StatusUnauthorized || y != x {
			t.Fatalf("wrong code %d = %d, without an account = %d", i+1, x, y)
		}
		if i+1 == 10 {
			m.waitFor(t, "Wrong sign-in codes")
		}
	}
	code := send()
	if len(code) != 8 {
		t.Fatalf("under guessing a code must have 8 digits, got %q", code)
	}
	if got := verify("u@example.com", code); got != http.StatusOK { // and the user can still sign in
		t.Fatalf("the longer code = %d, want 200", got)
	}
}
