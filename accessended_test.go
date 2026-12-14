package authx_test

import (
	"net/http"
	"slices"
	"sync"
	"testing"

	authx "github.com/alex-savin/go-auth-x"
)

// events records what an Authenticator's OnAccessEnded callback is told.
type events struct {
	mu   sync.Mutex
	list []authx.AccessEndedEvent
}

func (e *events) hook(a *authx.Authenticator) *events {
	a.OnAccessEnded(func(ev authx.AccessEndedEvent) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.list = append(e.list, ev)
	})
	return e
}

// take returns what was recorded since the last call, and forgets it.
func (e *events) take() []authx.AccessEndedEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	got := e.list
	e.list = nil
	return got
}

// expect checks that exactly one event was recorded since the last call: why, for u.
func (e *events) expect(t *testing.T, u *authx.AuthUser, why authx.AccessEnd) {
	t.Helper()
	got := e.take()
	if len(got) != 1 || got[0].Reason != why || got[0].UserID != u.ID || got[0].Sub != u.Sub || got[0].Email != u.Email {
		t.Fatalf("access-ended events = %+v; want one %q for %s (%s)", got, why, u.ID, u.Email)
	}
}

func (e *events) none(t *testing.T, what string) {
	t.Helper()
	if got := e.take(); len(got) != 0 {
		t.Fatalf("%s: access-ended events = %+v; want none", what, got)
	}
}

// The library tells the host each time it ends a user's access, with the reason.
func TestOnAccessEnded(t *testing.T) {
	a, s, mailer := newTestAuth(t)
	ev := (&events{}).hook(a)
	seedUser(t, s, "owner@example.com", "owner-horse-9!", true)
	admin := newClient(t, a)
	admin.login("owner@example.com", "owner-horse-9!")

	u := seedUser(t, s, "u@x.com", "correct-horse-9!", true)
	c1, c2 := newClient(t, a), newClient(t, a)
	c1.login("u@x.com", "correct-horse-9!")
	c2.login("u@x.com", "correct-horse-9!")
	ev.none(t, "signing in")

	if w := c1.do("POST", "/auth/api/sessions/revoke-others", nil); w.Code != http.StatusOK {
		t.Fatalf("revoke-others = %d", w.Code)
	}
	ev.expect(t, u, authx.AccessEndSignOutOthers)

	if w := c1.do("POST", "/auth/api/account/password", map[string]any{"current": "correct-horse-9!", "new": "a-changed-passphrase-4"}); w.Code != http.StatusOK {
		t.Fatalf("password change = %d %s", w.Code, w.Body.String())
	}
	ev.expect(t, u, authx.AccessEndPasswordChanged)

	_ = c1.do("POST", "/auth/password/reset/request", map[string]any{"email": "u@x.com"})
	token := tokenRe.FindStringSubmatch(mailer.waitFor(t, "Reset your password").html)[1]
	if w := c1.do("POST", "/auth/password/reset/confirm", map[string]any{"token": token, "password": "brand-new-passphrase-2"}); w.Code != http.StatusOK {
		t.Fatalf("reset = %d %s", w.Code, w.Body.String())
	}
	ev.expect(t, u, authx.AccessEndPasswordReset)

	steps := []struct {
		path string
		body map[string]any
		why  authx.AccessEnd
	}{
		{"/password", map[string]any{"password": "an-operators-passphrase-3"}, authx.AccessEndAdminPassword},
		{"/sessions/revoke", nil, authx.AccessEndAdminSignOut},
		{"/ban", map[string]any{"banned": true, "reason": "spam"}, authx.AccessEndBanned},
		{"/disabled", map[string]any{"disabled": true}, authx.AccessEndDisabled},
	}
	for _, st := range steps {
		if w := admin.do("POST", "/auth/admin/users/"+u.ID+st.path, st.body); w.Code != http.StatusOK {
			t.Fatalf("admin %s = %d %s", st.path, w.Code, w.Body.String())
		}
		ev.expect(t, u, st.why)
	}
	// Lifting a ban or a disable ends nothing.
	admin.do("POST", "/auth/admin/users/"+u.ID+"/ban", map[string]any{"banned": false})
	admin.do("POST", "/auth/admin/users/"+u.ID+"/disabled", map[string]any{"disabled": false})
	ev.none(t, "lifting a ban and a disable")

	if w := admin.do("DELETE", "/auth/admin/users/"+u.ID, nil); w.Code != http.StatusOK {
		t.Fatalf("admin delete = %d %s", w.Code, w.Body.String())
	}
	ev.expect(t, u, authx.AccessEndDeleted)

	me := seedUser(t, s, "me@x.com", "correct-horse-9!", true)
	c := newClient(t, a)
	c.login("me@x.com", "correct-horse-9!")
	c.reauth("correct-horse-9!")
	if w := c.do("DELETE", "/auth/api/account", nil); w.Code != http.StatusOK {
		t.Fatalf("self delete = %d %s", w.Code, w.Body.String())
	}
	ev.expect(t, me, authx.AccessEndDeleted)

	// Without a callback nothing is called, and nothing fails.
	a.OnAccessEnded(nil)
	other := seedUser(t, s, "other@x.com", "correct-horse-9!", true)
	if w := admin.do("POST", "/auth/admin/users/"+other.ID+"/sessions/revoke", nil); w.Code != http.StatusOK {
		t.Fatalf("admin sign-out without a callback = %d", w.Code)
	}
	ev.none(t, "no callback")
}

// Proving the mailbox of an unverified account takes it over from whoever set it up, unless this very
// browser signed it up: then nothing ends.
func TestOnAccessEndedTakeover(t *testing.T) {
	signup := func(t *testing.T) (*authx.Authenticator, *events, *client, string) {
		a, _, m := newTestAuth(t)
		ev := (&events{}).hook(a)
		b := newClient(t, a)
		if w := b.do("POST", "/auth/password/signup", map[string]any{"email": "new@x.com", "password": "my-chosen-password-1"}); w.Code != http.StatusOK {
			t.Fatalf("signup = %d", w.Code)
		}
		ev.none(t, "signing up")
		return a, ev, b, tokenRe.FindStringSubmatch(m.waitFor(t, "/auth/email/verify").text)[1]
	}

	t.Run("the browser that signed up", func(t *testing.T) {
		_, ev, b, tok := signup(t)
		b.do("GET", "/auth/email/verify?token="+tok, nil)
		ev.none(t, "verifying in the signing browser")
	})
	t.Run("another browser", func(t *testing.T) {
		a, ev, _, tok := signup(t)
		newClient(t, a).do("GET", "/auth/email/verify?token="+tok, nil)
		got := ev.take()
		if len(got) != 1 || got[0].Reason != authx.AccessEndTakeover || got[0].Email != "new@x.com" ||
			!slices.ContainsFunc(got, func(e authx.AccessEndedEvent) bool { return e.UserID != "" && e.Sub != "" }) {
			t.Fatalf("access-ended events = %+v; want one takeover of new@x.com", got)
		}
	})
}
