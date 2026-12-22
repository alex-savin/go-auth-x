package authx

import (
	"errors"
	"net/http"
	"strings"
	"time"
)

// impersonationTTL bounds an admin impersonation session — deliberately short.
const impersonationTTL = 30 * time.Minute

// adminCreateUser (POST /auth/admin/users) provisions a local user, optionally with a password and/or
// pre-verified email. The password (if any) still passes the full policy + breach gate.
func (a *Authenticator) adminCreateUser(c *reqCtx) {
	if !a.adminGuard(c) {
		return
	}
	if a.creds == nil {
		a.adminFail(c, http.StatusNotImplemented, "local credential store not configured", nil)
		return
	}
	var body struct {
		Email, Name, Password string
		EmailVerified         bool
	}
	if err := c.ShouldBindJSON(&body); err != nil || !validEmail(normEmail(body.Email)) {
		c.JSON(http.StatusBadRequest, H{"error": "a valid email is required"})
		return
	}
	email := normEmail(body.Email)
	if a.ownerEmailShielded(c, email) {
		return
	}
	if body.Password != "" {
		if msg := a.passwordPolicyError(c.Request.Context(), body.Password, email); msg != "" {
			c.JSON(http.StatusBadRequest, H{"error": msg})
			return
		}
	}
	u, err := a.creds.CreateLocalUser(email, clampName(body.Name, maxNameLen))
	if err != nil {
		if errors.Is(err, ErrEmailConflict) {
			c.JSON(http.StatusConflict, H{"error": "an account already exists for this email"})
			return
		}
		a.adminFail(c, http.StatusInternalServerError, "could not create user", err)
		return
	}
	if body.Password != "" {
		hash, herr := hashPassword(body.Password)
		if herr != nil || a.creds.SetPasswordHash(u.ID, hash, "bcrypt") != nil {
			// Don't leave a passwordless account the admin believes has a password — roll it back.
			_ = a.creds.DeleteUser(u.ID)
			a.adminFail(c, http.StatusInternalServerError, "could not set the user's password", herr)
			return
		}
	}
	if body.EmailVerified {
		if err := a.creds.SetEmailVerified(u.ID, true); err != nil {
			a.adminFail(c, http.StatusInternalServerError, "user created but could not be verified", err)
			return
		}
		u.EmailVerified = true
	}
	c.JSON(http.StatusOK, H{"ok": true, "user": u})
}

// adminSetPassword (POST /auth/admin/users/{id}/password) sets/resets a user's password (policy-checked).
func (a *Authenticator) adminSetPassword(c *reqCtx) {
	if !a.adminGuard(c) {
		return
	}
	if a.creds == nil {
		a.adminFail(c, http.StatusNotImplemented, "local credential store not configured", nil)
		return
	}
	id, ok := paramID(c, "id")
	if !ok {
		return
	}
	u, err := a.dir.UserByID(id)
	if err != nil {
		c.JSON(http.StatusNotFound, H{"error": "no such user"})
		return
	}
	if a.ownerShielded(c, u) {
		return
	}
	var body struct{ Password string }
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, H{"error": "invalid request"})
		return
	}
	if msg := a.passwordPolicyError(c.Request.Context(), body.Password, u.Email); msg != "" {
		c.JSON(http.StatusBadRequest, H{"error": msg})
		return
	}
	hash, herr := hashPassword(body.Password)
	if herr != nil || a.creds.SetPasswordHash(id, hash, "bcrypt") != nil {
		a.adminFail(c, http.StatusInternalServerError, "could not set password", herr)
		return
	}
	// An operator resets a password to take an account back: as with the user's own reset, what was
	// signed in to it ends.
	eerr := a.endAllAccess(u, AccessEndAdminPassword)
	a.creds.RecordAudit(id, u.Email, c.ClientIP(), "admin", "set_password", true, a.adminActor(c))
	a.notifySecurityChange(u, noticePasswordByAdmin)
	if eerr != nil {
		a.adminFail(c, http.StatusInternalServerError, "the password is set, but the user's sessions could not all be ended — try again", eerr)
		return
	}
	c.JSON(http.StatusOK, H{"ok": true})
}

// adminDeleteUser (DELETE /auth/admin/users/{id}) hard-deletes a user (cascade + audit anonymization)
// and revokes their sessions if session tracking is on.
func (a *Authenticator) adminDeleteUser(c *reqCtx) {
	if !a.adminGuard(c) {
		return
	}
	if a.creds == nil {
		a.adminFail(c, http.StatusNotImplemented, "local credential store not configured", nil)
		return
	}
	id, ok := paramID(c, "id")
	if !ok {
		return
	}
	u, uerr := a.dir.UserByID(id)
	if uerr != nil && !errors.Is(uerr, ErrNoUser) { // can't tell whose account this is: not deleted
		a.adminFail(c, http.StatusInternalServerError, "could not delete user", uerr)
		return
	}
	if uerr == nil {
		if a.ownerShielded(c, u) {
			return
		}
		// First: once the account is gone, a retry can't tell whose sessions to end.
		if err := a.revokeSessions(u.Sub); err != nil {
			a.adminFail(c, http.StatusInternalServerError, "could not delete user: their sessions could not be ended", err)
			return
		}
	}
	if err := a.creds.DeleteUser(id); err != nil {
		a.adminFail(c, http.StatusInternalServerError, "could not delete user", err)
		return
	}
	if uerr == nil {
		_ = a.revokeSessions(u.Sub) // one signed in since (logged when it fails)
	} else {
		u = nil
	}
	a.accessEnded(u, id, AccessEndDeleted)
	c.JSON(http.StatusOK, H{"ok": true})
}

// adminSetBan (POST /auth/admin/users/{id}/ban) sets or clears a time-boxed ban with a reason. When
// banning and session tracking is on, live sessions are revoked so the ban takes effect immediately.
func (a *Authenticator) adminSetBan(c *reqCtx) {
	if !a.adminGuard(c) {
		return
	}
	id, ok := paramID(c, "id")
	if !ok {
		return
	}
	// The flag is required: a body that doesn't parse, or leaves it out, must not read as
	// {"banned": false} and lift the ban.
	var in struct {
		Banned *bool
		Reason string
		Until  *string // optional RFC3339; nil/empty = permanent while banned
	}
	if err := c.ShouldBindJSON(&in); err != nil || in.Banned == nil {
		c.JSON(http.StatusBadRequest, H{"error": "banned (true or false) is required"})
		return
	}
	body := struct {
		Banned bool
		Reason string
		Until  *string
	}{*in.Banned, in.Reason, in.Until}
	target, terr := a.dir.UserByID(id)
	if terr != nil {
		c.JSON(http.StatusNotFound, H{"error": "no such user"})
		return
	}
	if a.ownerShielded(c, target) {
		return
	}
	var until *time.Time
	if body.Until != nil && *body.Until != "" {
		t, perr := time.Parse(time.RFC3339, *body.Until)
		if perr != nil {
			c.JSON(http.StatusBadRequest, H{"error": "until must be RFC3339"})
			return
		}
		until = &t
	}
	if err := a.dir.SetUserBan(id, body.Banned, until, strings.TrimSpace(body.Reason)); err != nil {
		a.adminFail(c, http.StatusInternalServerError, "could not update ban", err)
		return
	}
	u, _ := a.dir.UserByID(id)
	event := "unban"
	if body.Banned {
		event = "ban"
	}
	if a.creds != nil { // leave a forensic trail for this security-relevant admin action
		email := ""
		if u != nil {
			email = u.Email
		}
		a.creds.RecordAudit(id, email, c.ClientIP(), "admin", event, true, strings.TrimSpace(a.adminActor(c)+" "+strings.TrimSpace(body.Reason)))
	}
	if body.Banned {
		err := a.revokeSessions(target.Sub)
		a.accessEnded(u, id, AccessEndBanned)
		if err != nil {
			a.adminFail(c, http.StatusInternalServerError, "the user is banned, but their sessions could not be ended — try again", err)
			return
		}
	}
	c.JSON(http.StatusOK, H{"ok": true, "banned": body.Banned})
}

// adminImpersonate (POST /auth/admin/users/{id}/impersonate) mints a short-lived session for the target
// user carrying an ImpersonatedBy marker. It mints directly (NOT through completeLogin) so the target's
// own 2FA gate doesn't challenge the admin, and stamps the admin's subject for the audit + the banner.
func (a *Authenticator) adminImpersonate(c *reqCtx) {
	if !a.adminGuard(c) {
		return
	}
	id, ok := paramID(c, "id")
	if !ok {
		return
	}
	target, err := a.dir.UserByID(id)
	if err != nil {
		c.JSON(http.StatusNotFound, H{"error": "no such user"})
		return
	}
	if a.ownerShielded(c, target) { // a key doesn't get to be the owner
		return
	}
	// NOTE: the disabled/banned login gate is intentionally NOT applied here — an operator may need to
	// impersonate a suspended user to investigate. This is safe: the endpoint is adminGuard-protected,
	// the ImpersonatedBy marker blocks re-escalation through adminGuard, the session is short-lived
	// (impersonationTTL) and audited, and it mints outside completeLogin by design.
	// Resolve a NON-EMPTY impersonator marker. ImpersonatedBy == "" is the "not impersonating" sentinel,
	// so an API-key caller (no session cookie) must be stamped as apikey:<id> — never left blank, which
	// would mint a genuine-looking session (and, if the target is the owner, a real owner session).
	// It names what authorized the request (adminActor): the key when a key did, not whoever's session
	// cookie the caller also sent.
	adminSub := a.adminActor(c)
	if adminSub == "" {
		c.JSON(http.StatusForbidden, H{"error": "impersonation requires an identifiable admin actor"})
		return
	}
	var groups []string
	if gs, gerr := a.dir.UserGroups(id); gerr == nil {
		groups = groupNames(globalGroups(gs)) // org groups never ride in the cookie (see completeLogin)
	}
	// Impersonation sees the target's default active org too, so an org-scoped app renders as the
	// user would see it (adminGuard still refuses the session for admin verbs via ImpersonatedBy).
	var orgID, orgRole string
	if a.orgs != nil {
		orgID, orgRole = a.defaultOrgClaims(id)
	}
	sid := a.newSessionID()
	claims := SessionClaims{
		Email: target.Email, Name: target.Name, Groups: groups, SID: sid, ImpersonatedBy: adminSub, Org: orgID, OrgRole: orgRole,
	}
	merr := a.markSession(&claims, id)
	sess, serr := mintSessionWith(a.cfg.SessionSecret, claims, target.Sub, time.Now(), impersonationTTL)
	if merr != nil || serr != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "could not impersonate"})
		return
	}
	// Record before the cookie (see completeLogin) so an unrecorded impersonation session isn't
	// immediately rejected by the fail-closed revocation check.
	if rerr := a.recordSession(c.Request, sid, target.Sub, id, impersonationTTL); rerr != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "could not impersonate"})
		return
	}
	a.setCookie(c, sessionCookie, sess, int(impersonationTTL/time.Second))
	a.issueCSRF(c)
	if a.creds != nil {
		a.creds.RecordAudit(id, target.Email, c.ClientIP(), "admin", "impersonate_start", true, adminSub)
	}
	c.JSON(http.StatusOK, H{"ok": true, "impersonating": target.Email})
}

// StopImpersonating (POST /auth/api/stop-impersonating) ends an impersonation session. It revokes the
// impersonation session and clears the cookies; the admin then signs back in with their own account
// (clean, and it avoids resurrecting a dropped OIDC id_token from the original admin session).
func (a *Authenticator) StopImpersonating(c *reqCtx) {
	sc := a.sessionOf(c)
	if sc == nil || sc.ImpersonatedBy == "" {
		c.JSON(http.StatusBadRequest, H{"error": "not impersonating"})
		return
	}
	if sc.SID != "" && a.sessions != nil {
		if err := a.sessions.RevokeSession(sc.SID); err != nil {
			a.log().Error("authx: could not end an impersonation session", "error", err)
		}
	}
	if a.creds != nil { // record the end of the impersonation for a complete accountability trail
		a.creds.RecordAudit("", sc.Email, c.ClientIP(), "admin", "impersonate_stop", true, sc.ImpersonatedBy)
	}
	a.clearCookie(c, sessionCookie)
	a.clearCookie(c, csrfCookie)
	c.JSON(http.StatusOK, H{"ok": true})
}

// adminListUserSessions (GET /auth/admin/users/{id}/sessions) lists a user's active sessions.
func (a *Authenticator) adminListUserSessions(c *reqCtx) {
	if !a.adminGuard(c) {
		return
	}
	if a.sessions == nil {
		c.JSON(http.StatusNotImplemented, H{"error": "session management not available"})
		return
	}
	id, ok := paramID(c, "id")
	if !ok {
		return
	}
	u, err := a.dir.UserByID(id)
	if err != nil {
		c.JSON(http.StatusNotFound, H{"error": "no such user"})
		return
	}
	recs, lerr := a.sessions.ListSessionsForUser(u.Sub)
	if lerr != nil {
		a.adminFail(c, http.StatusInternalServerError, "could not list sessions", lerr)
		return
	}
	c.JSON(http.StatusOK, H{"sessions": recs})
}

// adminRevokeUserSessions (POST /auth/admin/users/{id}/sessions/revoke) signs a user out everywhere.
func (a *Authenticator) adminRevokeUserSessions(c *reqCtx) {
	if !a.adminGuard(c) {
		return
	}
	if a.sessions == nil {
		c.JSON(http.StatusNotImplemented, H{"error": "session management not available"})
		return
	}
	id, ok := paramID(c, "id")
	if !ok {
		return
	}
	u, err := a.dir.UserByID(id)
	if err != nil {
		c.JSON(http.StatusNotFound, H{"error": "no such user"})
		return
	}
	if a.ownerShielded(c, u) {
		return
	}
	if a.creds != nil {
		err = a.endAllAccess(u, AccessEndAdminSignOut) // the user's OAuth grants and pending change of address too
		a.creds.RecordAudit(id, u.Email, c.ClientIP(), "admin", "revoke_sessions", err == nil, a.adminActor(c))
	} else {
		err = a.revokeSessions(u.Sub)
		a.accessEnded(u, "", AccessEndAdminSignOut)
	}
	if err != nil {
		a.adminFail(c, http.StatusInternalServerError, "could not revoke sessions", err)
		return
	}
	c.JSON(http.StatusOK, H{"ok": true})
}
