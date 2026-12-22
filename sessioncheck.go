package authx

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"
)

// sessionRetryWait is the pause before a failed session check is tried once more.
const sessionRetryWait = 25 * time.Millisecond

// sessionRevoked reports whether a session with a valid cookie must be refused all the same. With a
// SessionStore its record decides. Without one (or for a cookie from before it was wired) the account
// does: see accountEnded. When the check itself fails, sessionCheckFailed decides.
func (a *Authenticator) sessionRevoked(sc *SessionClaims) bool {
	if sc == nil {
		return false
	}
	if a.sessions == nil || sc.SID == "" {
		return a.accountEnded(sc)
	}
	var revoked bool
	err := retryOnce(func() (err error) {
		revoked, err = a.sessions.IsRevoked(sc.SID)
		return err
	})
	if err != nil {
		return a.sessionCheckFailed(err)
	}
	return revoked
}

// accountEnded reports whether the account behind a session that has no server-side record may no
// longer use it: it was disabled, banned or deleted, or its password was set, changed or reset since
// (SessionClaims.AccountMark). It reads the account on every call, which is what a stateless cookie
// can't answer by itself. A session of someone the CredentialStore doesn't keep (an OIDC login with
// nothing stored) has no account to check.
func (a *Authenticator) accountEnded(sc *SessionClaims) bool {
	if a.creds == nil {
		return false
	}
	var u *AuthUser
	err := retryOnce(func() (err error) {
		u, err = a.creds.UserBySub(sc.Subject)
		if errors.Is(err, ErrNoUser) {
			u, err = nil, nil
		}
		return err
	})
	if err != nil {
		return a.sessionCheckFailed(err)
	}
	if u == nil {
		return sc.AccountMark != "" || strings.HasPrefix(sc.Subject, "local:") // it had an account: deleted
	}
	// An operator may look at a blocked account: impersonating it is allowed (see adminImpersonate).
	if blocked, _ := u.loginBlocked(); blocked && sc.ImpersonatedBy == "" {
		return true
	}
	if sc.AccountMark == "" { // minted before the claim existed, or while a SessionStore was wired
		return false
	}
	var mark string
	if err := retryOnce(func() (err error) { mark, err = a.accountMark(u.ID); return err }); err != nil {
		return a.sessionCheckFailed(err)
	}
	return mark != sc.AccountMark
}

// accountMark is a fingerprint of the account's password, carried by sessions that have no
// server-side record so that a new password ends them. It gives nothing away: a bcrypt hash holds a
// random salt, and an account without a password is only its id.
func (a *Authenticator) accountMark(userID string) (string, error) {
	hash, _, err := a.passwordHash(userID)
	if err != nil && !errors.Is(err, ErrNoCredential) {
		return "", err
	}
	sum := sha256.Sum256([]byte("authx account mark\x00" + userID + "\x00" + hash))
	return base64.RawURLEncoding.EncodeToString(sum[:16]), nil
}

// markSession puts the account's mark on a session about to be minted, when it needs one: there is an
// account, and no SessionStore to end the session with. A failure ends the sign-in.
func (a *Authenticator) markSession(sc *SessionClaims, userID string) error {
	if sc.SID != "" || a.creds == nil || userID == "" {
		return nil
	}
	mark, err := a.accountMark(userID)
	sc.AccountMark = mark
	return err
}

// sessionCheckFailed is the answer when a session could not be checked. By default the session goes
// on: a store that is briefly away must not sign everyone out. With Config.StrictSessions it is
// refused until the store is back. Either way it is logged, at most once a minute: every request of
// an outage ends here.
func (a *Authenticator) sessionCheckFailed(err error) (refuse bool) {
	now := time.Now().Unix()
	if last := a.sessionErrLogged.Load(); now-last >= 60 && a.sessionErrLogged.CompareAndSwap(last, now) {
		a.log().Error("authx: could not check whether sessions were ended", "sessions_refused", a.cfg.StrictSessions, "error", err)
	}
	return a.cfg.StrictSessions
}

// warnStateless says once, at start-up, what a deployment without a SessionStore can't do.
func (a *Authenticator) warnStateless() {
	if a.creds == nil || a.sessions != nil {
		return
	}
	a.statelessWarned.Do(func() {
		a.log().Warn("authx: no SessionStore is set: signing out can't end a copy of the cookie, and users can't sign out other devices. " +
			"Disabling, banning or deleting a user and changing their password still end their sessions, at the cost of reading the account on every request. " +
			"Call SetSessionStore to change this (gormstore implements it).")
	})
}

func retryOnce(f func() error) error {
	err := f()
	if err != nil {
		time.Sleep(sessionRetryWait)
		err = f()
	}
	return err
}
