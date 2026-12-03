package authx

import (
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Step-up with a passkey: the signed-in user re-proves one of their registered passkeys, as
// POST /auth/reauth re-proves a password or a code, and gets the same step-up cookie, marked as made
// with a passkey. It is the passkey second-factor ceremony (twofactor_webauthn.go) with the user taken
// from the session instead of the 2fa-pending cookie: a non-discoverable assertion over the user's own
// credentials, with user verification required, its challenge single-use, and a cloned credential
// refused.
//
// A passkey step-up passes RequireStepUpHTTP and StepUpFresh, which guard the consumer's routes. The
// library's own account changes still take a password or a code from a user who has one
// (accountStepUpFresh); a user whose only sign-in method is passkeys needs this step-up for them only
// under Config.PasskeyAccountStepUp (accountChangeAllowed).

// ReAuthWebauthnBegin (POST /auth/reauth/webauthn/begin, session-gated) starts a passkey assertion
// over the signed-in user's registered credentials.
func (a *Authenticator) ReAuthWebauthnBegin(c *reqCtx) {
	if a.wauthn == nil {
		c.JSON(http.StatusNotImplemented, H{"error": "passkeys not available"})
		return
	}
	au, err := a.currentAuthUser(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, H{"error": "unauthenticated"})
		return
	}
	wu, err := a.wauthnUserFor(au)
	if err != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "could not start passkey verification"})
		return
	}
	if len(wu.creds) == 0 {
		c.JSON(http.StatusBadRequest, H{"error": "no passkey registered on this account"})
		return
	}
	assertion, sd, err := a.wauthn.BeginLogin(wu, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "could not start passkey verification"})
		return
	}
	if err := a.setWauthnFlow(c, sd); err != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "could not start passkey verification"})
		return
	}
	c.JSON(http.StatusOK, assertion)
}

// ReAuthWebauthnFinish (POST /auth/reauth/webauthn/finish, session-gated) verifies the assertion and,
// on success, sets the step-up cookie (made with a passkey).
func (a *Authenticator) ReAuthWebauthnFinish(c *reqCtx) {
	if a.wauthn == nil {
		c.JSON(http.StatusNotImplemented, H{"error": "passkeys not available"})
		return
	}
	au, err := a.currentAuthUser(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, H{"error": "unauthenticated"})
		return
	}
	// The same budget as POST /auth/reauth: a session can't use one to get more tries at the other.
	if a.ipLimiter != nil && !a.ipLimiter.Allow("reauth:"+c.rateIP()) {
		c.tooMany("too many attempts — wait and try again")
		return
	}
	if a.acctLimiter != nil && !a.acctLimiter.Allow("reauth:"+au.Sub) {
		c.tooMany("too many attempts — wait and try again")
		return
	}
	sd, err := a.getWauthnFlow(c)
	if err != nil || !a.spendChallenge(sd) {
		c.JSON(http.StatusBadRequest, H{"error": "verification expired — try again"})
		return
	}
	a.clearCookie(c, wauthnFlowCookie)
	wu, err := a.wauthnUserFor(au)
	if err != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "re-authentication failed"})
		return
	}
	// FinishLogin checks that the ceremony was begun for this user (the session's user handle), that
	// the credential is one of theirs, the origin, the challenge, user verification and the signature.
	cred, err := a.wauthn.FinishLogin(wu, *sd, c.Request)
	if err != nil {
		a.creds.RecordAudit(au.ID, au.Email, c.ClientIP(), "passkey", "reauth", false, "")
		c.JSON(http.StatusForbidden, H{"error": "re-authentication failed"})
		return
	}
	if cred.Authenticator.CloneWarning { // possible cloned credential — refuse
		a.creds.RecordAudit(au.ID, au.Email, c.ClientIP(), "passkey", "clone_warning", false, "")
		c.JSON(http.StatusForbidden, H{"error": "re-authentication failed (security check)"})
		return
	}
	_ = a.creds.TouchPasskey(cred.ID, cred.Authenticator.SignCount)
	a.setStepUpCookie(c, au.Sub, stepUpPasskey)
	a.creds.RecordAudit(au.ID, au.Email, c.ClientIP(), "passkey", "reauth", true, "")
	c.JSON(http.StatusOK, H{"ok": true})
}
