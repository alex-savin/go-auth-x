package authx

import (
	"errors"
	"net/http"
	"time"
)

// errRevokedSession marks a parsed-but-revoked session so the gate treats it as no session at all.
var errRevokedSession = errors.New("authx: session revoked")

// SessionRecord is a server-side record of an issued session, used for revocation and device listing.
// It is written at login and read back for the "your sessions" list; only non-secret metadata.
type SessionRecord struct {
	SID       string    `json:"id"`
	Subject   string    `json:"-"`
	UserID    string    `json:"-"` // opaque; see AuthUser.ID ("" when the session isn't tied to a stored user)
	UserAgent string    `json:"userAgent,omitempty"`
	IP        string    `json:"ip,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	Current   bool      `json:"current"` // set by the engine when listing; not persisted
}

// SessionStore is OPTIONAL persistence that layers server-side revocation over the stateless
// signed-cookie default. Wire it with SetSessionStore to enable sign-out-everywhere, per-device
// list/revoke, and ban-revokes-all. Sessions minted before a store is configured carry no SID and are
// simply not tracked (they remain valid until they expire) — enable the store from the start for full
// coverage. It mirrors the pluggable RateLimiter seam: nil = today's pure-stateless behavior.
type SessionStore interface {
	// RecordSession persists a freshly minted session (best-effort; a failure must not block login).
	RecordSession(rec SessionRecord) error
	// IsRevoked reports whether the session with this SID must be rejected. It returns true for an
	// explicitly-revoked session AND for an UNKNOWN sid: because RecordSession runs at mint and rows are
	// only ever tombstoned (never deleted), a missing record means a lost write, and honoring it would
	// leave an un-revocable session. Return (false, err) on a genuine store error so the caller can fail
	// open (a transient outage must not mass-logout). Only sessions with a non-empty SID are checked.
	IsRevoked(sid string) (bool, error)
	RevokeSession(sid string) error
	RevokeAllForUser(subject string) error
	ListSessionsForUser(subject string) ([]SessionRecord, error)
}

// SetSessionStore enables optional server-side session revocation + device listing.
func (a *Authenticator) SetSessionStore(s SessionStore) { a.sessions = s }

// SessionsEnabled reports whether server-side session tracking/revocation is wired.
func (a *Authenticator) SessionsEnabled() bool { return a != nil && a.sessions != nil }

// newSessionID returns a random session id when a store is configured, else "" (stateless default).
func (a *Authenticator) newSessionID() string {
	if a.sessions == nil {
		return ""
	}
	return randToken()
}

// recordSession persists a freshly minted session when a store is configured. It is REQUIRED, not
// best-effort: because IsRevoked fails closed on an unknown SID, a session that wasn't durably recorded
// would be rejected on its very next request (a "logged in, then instantly logged out" lockout). So a
// record failure must fail the login rather than hand out an un-usable cookie — callers record BEFORE
// setting the cookie and abort on error. Returns nil when no store is wired (the stateless default).
func (a *Authenticator) recordSession(r *http.Request, sid, subject, userID string, ttl time.Duration) error {
	if a.sessions == nil || sid == "" {
		return nil
	}
	now := time.Now()
	return a.sessions.RecordSession(SessionRecord{
		SID: sid, Subject: subject, UserID: userID,
		UserAgent: truncate(r.UserAgent(), 400), IP: a.clientIP(r),
		CreatedAt: now, ExpiresAt: now.Add(ttl),
	})
}

// sessionRevoked reports whether a parsed session has been revoked server-side. Allowed (false) when
// no store is configured, the cookie predates the store (no SID), or the store errors (fail-open on a
// transient store fault, to avoid mass logout on a blip).
func (a *Authenticator) sessionRevoked(sc *SessionClaims) bool {
	if a.sessions == nil || sc == nil || sc.SID == "" {
		return false
	}
	revoked, err := a.sessions.IsRevoked(sc.SID)
	return err == nil && revoked
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// SessionList (GET /auth/api/sessions) lists the signed-in user's active sessions, flagging the one
// making this request. Requires a session store.
func (a *Authenticator) SessionList(c *reqCtx) {
	sc := a.sessionOf(c)
	if sc == nil {
		c.JSON(http.StatusUnauthorized, H{"error": "unauthenticated"})
		return
	}
	if a.sessions == nil {
		c.JSON(http.StatusNotImplemented, H{"error": "session management not available"})
		return
	}
	recs, err := a.sessions.ListSessionsForUser(sc.Subject)
	if err != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "could not list sessions"})
		return
	}
	out := make([]SessionRecord, 0, len(recs))
	for _, r := range recs {
		r.Current = r.SID == sc.SID
		out = append(out, r)
	}
	c.JSON(http.StatusOK, H{"sessions": out})
}

// SessionRevoke (DELETE /auth/api/sessions/{sid}) revokes one of the user's own sessions. It verifies
// the SID belongs to the caller before revoking, so a user can't revoke another account's session.
func (a *Authenticator) SessionRevoke(c *reqCtx) {
	sc := a.sessionOf(c)
	if sc == nil {
		c.JSON(http.StatusUnauthorized, H{"error": "unauthenticated"})
		return
	}
	if a.sessions == nil {
		c.JSON(http.StatusNotImplemented, H{"error": "session management not available"})
		return
	}
	target := c.Param("sid")
	recs, err := a.sessions.ListSessionsForUser(sc.Subject)
	if err != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "could not revoke session"})
		return
	}
	owned := false
	for _, r := range recs {
		if r.SID == target {
			owned = true
			break
		}
	}
	if !owned {
		c.JSON(http.StatusNotFound, H{"error": "no such session"})
		return
	}
	if err := a.sessions.RevokeSession(target); err != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "could not revoke session"})
		return
	}
	if target == sc.SID { // revoking the current session is a logout — clear the cookies too
		a.clearCookie(c, sessionCookie)
		a.clearCookie(c, csrfCookie)
	}
	c.JSON(http.StatusOK, H{"ok": true})
}

// SessionRevokeOthers (POST /auth/api/sessions/revoke-others) revokes every session except the current
// one — "sign out my other devices".
func (a *Authenticator) SessionRevokeOthers(c *reqCtx) {
	sc := a.sessionOf(c)
	if sc == nil {
		c.JSON(http.StatusUnauthorized, H{"error": "unauthenticated"})
		return
	}
	if a.sessions == nil {
		c.JSON(http.StatusNotImplemented, H{"error": "session management not available"})
		return
	}
	// The apps the user connected act as them too: their grants end with the other sessions.
	revoked, err := a.revokeOtherSessions(sc.Subject, sc.SID)
	err = errors.Join(err, a.endGrants(sc.Subject))
	if a.creds != nil {
		if u, uerr := a.creds.UserBySub(sc.Subject); uerr == nil {
			a.cancelPendingEmailChange(u.ID)
			a.accessEnded(u, "", AccessEndSignOutOthers)
		}
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "could not end every other session — try again"})
		return
	}
	c.JSON(http.StatusOK, H{"ok": true, "revoked": revoked})
}

// revokeOtherSessions revokes every recorded session of sub except keepSID (none without a
// SessionStore), returning how many it revoked and an error when any of them may still be live.
func (a *Authenticator) revokeOtherSessions(sub, keepSID string) (int, error) {
	if a.sessions == nil {
		return 0, nil
	}
	recs, err := a.sessions.ListSessionsForUser(sub)
	if err != nil {
		a.log().Error("authx: could not list a user's sessions to end them", "error", err)
		return 0, err
	}
	revoked := 0
	var errs error
	for _, r := range recs {
		if r.SID == keepSID {
			continue
		}
		if err := a.sessions.RevokeSession(r.SID); err != nil {
			errs = errors.Join(errs, err)
			continue
		}
		revoked++
	}
	if errs != nil {
		a.log().Error("authx: could not end some of a user's sessions", "error", errs)
	}
	return revoked, errs
}

// revokeSessions ends every recorded session of sub (nothing without a SessionStore). It tries more
// than once, and logs and returns the error when they may still be live: a caller that took an
// account back must not report it done.
func (a *Authenticator) revokeSessions(sub string) error {
	if a.sessions == nil {
		return nil
	}
	var err error
	for _, wait := range []time.Duration{0, 50 * time.Millisecond, 200 * time.Millisecond} {
		time.Sleep(wait)
		if err = a.sessions.RevokeAllForUser(sub); err == nil {
			return nil
		}
	}
	a.log().Error("authx: could not end a user's sessions", "error", err)
	return err
}

// endGrants ends every grant sub gave an OAuth client, when the credential store is also the OAuth
// provider's (both reference stores are).
func (a *Authenticator) endGrants(sub string) error {
	os, ok := a.creds.(OAuthStore)
	if !ok || sub == "" {
		return nil
	}
	_, err := os.RevokeOAuthGrants(OAuthGrantFilter{Subject: sub}, time.Now().UTC())
	if err != nil {
		a.log().Error("authx: could not end a user's OAuth grants", "error", err)
	}
	return err
}

// endAllAccess ends everything that acts as u: its sessions, the grants it gave OAuth clients (when
// the credential store is also the OAuth provider's, as both reference stores are), and a change of
// address it has pending. For when an account is taken back — a password reset, an operator's reset
// or sign-out — from whoever may hold a session or a refresh token of it. Then the host's
// OnAccessEnded callback ends what the host keeps, for why. It does as much as it can, and returns an
// error when a session or a grant may still be live.
func (a *Authenticator) endAllAccess(u *AuthUser, why AccessEnd) error {
	err := errors.Join(a.revokeSessions(u.Sub), a.endGrants(u.Sub))
	a.cancelPendingEmailChange(u.ID)
	a.accessEnded(u, "", why)
	return err
}
