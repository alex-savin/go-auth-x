package authx

import (
	"errors"
	"testing"
)

// accountStore answers for one account, or fails.
type accountStore struct {
	CredentialStore
	user *AuthUser
	hash string
	err  error
}

func (s *accountStore) UserBySub(string) (*AuthUser, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.user == nil {
		return nil, ErrNoUser
	}
	return s.user, nil
}

func (s *accountStore) PasswordHash(string) (string, string, error) {
	if s.hash == "" {
		return "", "", ErrNoCredential
	}
	return s.hash, "bcrypt", nil
}

func TestAccountEnded(t *testing.T) {
	ok, off := &AuthUser{ID: "1"}, &AuthUser{ID: "1", Disabled: true}
	mark := func(hash string) string {
		m, err := (&Authenticator{creds: &accountStore{user: ok, hash: hash}}).accountMark("1")
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	down := &accountStore{err: errors.New("down")}
	for _, c := range []struct {
		name   string
		store  CredentialStore
		sub    string
		claims SessionClaims
		strict bool
		want   bool
	}{
		{"no credential store", nil, "local:1", SessionClaims{}, false, false},
		{"an IdP user the app doesn't store", &accountStore{}, "idp|7", SessionClaims{}, false, false},
		{"an IdP user whose account was deleted", &accountStore{}, "idp|7", SessionClaims{AccountMark: "m"}, false, true},
		{"a deleted local user, cookie from before the mark", &accountStore{}, "local:1", SessionClaims{}, false, true},
		{"a live user, cookie from before the mark", &accountStore{user: ok, hash: "h"}, "local:1", SessionClaims{}, false, false},
		{"the same password", &accountStore{user: ok, hash: "h"}, "local:1", SessionClaims{AccountMark: mark("h")}, false, false},
		{"another password", &accountStore{user: ok, hash: "h2"}, "local:1", SessionClaims{AccountMark: mark("h")}, false, true},
		{"a first password", &accountStore{user: ok, hash: "h"}, "local:1", SessionClaims{AccountMark: mark("")}, false, true},
		{"disabled", &accountStore{user: off}, "local:1", SessionClaims{}, false, true},
		{"disabled, looked at by an operator", &accountStore{user: off}, "local:1", SessionClaims{ImpersonatedBy: "apikey:1"}, false, false},
		{"store down", down, "local:1", SessionClaims{}, false, false},
		{"store down, strict", down, "local:1", SessionClaims{}, true, true},
	} {
		a := &Authenticator{cfg: Config{StrictSessions: c.strict}}
		if c.store != nil {
			a.creds = c.store
		}
		c.claims.Subject = c.sub
		if got := a.sessionRevoked(&c.claims); got != c.want {
			t.Errorf("%s: refused = %v, want %v", c.name, got, c.want)
		}
	}
}
