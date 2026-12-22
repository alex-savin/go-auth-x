package authx

import (
	"errors"
	"time"
)

// completeLogin is the single funnel every in-app auth method ends in — the same final
// steps the OIDC Callback performs. The caller has ALREADY authenticated the user
// (password verified / passkey asserted / token redeemed / social verified) and resolved
// the local User, so id.Subject MUST be that user's stable Sub. It runs the Authorizer
// (multi-tenant provisioning: upsert user, accept invites, auto-provision account), mints
// the session cookie, issues a CSRF token, and clears in-flight auth cookies.
//
// Because all four methods funnel here, no method can mint a session that bypasses
// provisioning or the disabled/verified gates the callers enforce before calling in.
// It returns twoFactorRequired=true when the user has confirmed TOTP: instead of the full session it
// sets a short-lived 2fa-pending cookie, and the caller must tell the client to finish at
// POST /auth/2fa/verify. Otherwise it mints the session and returns false.
// firstFactorCred, when non-nil, is the WebAuthn credential ID that satisfied the FIRST factor (a
// primary passkey login). It is carried into the 2fa-pending cookie so passkey-as-2FA can refuse the
// SAME credential as the second factor (a different passkey, or TOTP/recovery, is still accepted).
func (a *Authenticator) completeLogin(c *reqCtx, id Identity, remember bool, firstFactorCred []byte) (twoFactorRequired bool, err error) {
	return a.completeLoginWith(c, id, remember, firstFactorCred, "")
}

// loginBlockedError refuses a session to a user who may not sign in (disabled or banned); its
// message is safe to show.
type loginBlockedError struct{ msg string }

func (e loginBlockedError) Error() string { return e.msg }

// completeLoginWith is completeLogin carrying the IdP's raw id_token (the OIDC callback's), kept in
// the session for RP-initiated logout. A login that stops for the second factor drops it.
func (a *Authenticator) completeLoginWith(c *reqCtx, id Identity, remember bool, firstFactorCred []byte, idToken string) (twoFactorRequired bool, err error) {
	id.Name = clampName(id.Name, maxNameLen) // it rides in the session and 2fa-pending cookies
	var role string
	if a.authorizer != nil {
		r, aerr := a.authorizer.Authorize(c.Request.Context(), id)
		if aerr != nil {
			return false, aerr
		}
		role = r
	}
	// Resolve the local user once (for group enrichment + the 2FA check).
	// Only "no such user" (a stateless deployment: an IdP login with no stored account) goes on
	// without one. Any other failure to read the user ends the login: carried on, it would skip the
	// disabled/banned check and the second factor below.
	var u *AuthUser
	if a.creds != nil {
		var uerr error
		if u, uerr = a.creds.UserBySub(id.Subject); uerr != nil && !errors.Is(uerr, ErrNoUser) {
			return false, uerr
		}
	}
	// Every method funnels here, so this is the one place a disabled or banned user is stopped
	// (callers check too, with their own responses).
	if blocked, msg := u.loginBlocked(); blocked {
		return false, loginBlockedError{msg}
	}
	// Enrich the session with the user's GLOBAL groups (for per-group access control) when a
	// directory is wired and the upstream identity didn't already carry groups (e.g. local/social
	// logins; OIDC logins keep the IdP-asserted groups). Org-scoped groups are filtered out —
	// their names collide across orgs, so they are checked live (RequireOrgGroupsHTTP), never
	// baked into the cookie.
	dirGroups := false
	if a.dir != nil && u != nil && len(id.Groups) == 0 {
		if gs, gerr := a.dir.UserGroups(u.ID); gerr == nil {
			id.Groups, dirGroups = groupNames(globalGroups(gs)), true
		}
	}
	// Second-factor gate: if the user has confirmed TOTP, don't mint the session yet — stash the
	// half-authenticated identity in a signed, short-lived pending cookie and require a code.
	needsCode := false
	if u != nil {
		var terr error
		if needsCode, terr = a.userHasTOTP(u.ID); terr != nil {
			return false, terr // unknown is not "no second factor"
		}
	}
	if needsCode {
		pending, perr := a.mintPending(Identity{Subject: id.Subject, Email: id.Email, Name: id.Name, Groups: id.Groups}, dirGroups, role, remember, firstFactorCred)
		if perr != nil {
			return false, perr
		}
		a.setCookie(c, twoFactorPendingCookie, pending, int(twoFactorPendingTTL/time.Second))
		a.clearCookie(c, flowCookie)
		return true, nil
	}
	ttl := sessionTTL
	if remember {
		ttl = rememberTTL
	}
	// Active-org enrichment: a sole org membership becomes the session's active org (several = none;
	// the app prompts and switches). Cookie-carried like groups, re-verified live by the org gates.
	var orgID, orgRole string
	if a.orgs != nil && u != nil {
		orgID, orgRole = a.defaultOrgClaims(u.ID)
	}
	sid := a.newSessionID()
	var uid string
	if u != nil {
		uid = u.ID
	}
	claims := SessionClaims{
		Email: id.Email, Name: id.Name, Groups: id.Groups, DirGroups: dirGroups, Role: role, IDToken: idToken, SID: sid, Org: orgID, OrgRole: orgRole,
	}
	if merr := a.markSession(&claims, uid); merr != nil {
		return false, merr
	}
	session, serr := mintSessionWith(a.cfg.SessionSecret, claims, id.Subject, time.Now(), ttl)
	if serr != nil {
		return false, serr
	}
	// Record BEFORE issuing the cookie so a lost RecordSession write fails the login cleanly instead of
	// minting a session that IsRevoked would reject on its next request.
	if rerr := a.recordSession(c.Request, sid, id.Subject, uid, ttl); rerr != nil {
		return false, rerr
	}
	a.setCookie(c, sessionCookie, session, int(ttl/time.Second))
	a.issueCSRF(c)
	a.clearCookie(c, flowCookie)
	return false, nil
}
