package authx

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// passkeyView is the JSON-safe projection of a passkey (no credential bytes).
type passkeyView struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	CreatedAt  time.Time `json:"createdAt"`
	LastUsedAt time.Time `json:"lastUsedAt"`
}

// AccountInfo (GET /auth/api/account) returns the signed-in user's identity + sign-in methods.
func (a *Authenticator) AccountInfo(c *reqCtx) {
	au, err := a.currentAuthUser(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, H{"error": "unauthenticated"})
		return
	}
	pks, _ := a.creds.Passkeys(au.ID)
	views := make([]passkeyView, 0, len(pks))
	for _, p := range pks {
		views = append(views, passkeyView{ID: p.ID, Name: p.Name, CreatedAt: p.CreatedAt, LastUsedAt: p.LastUsedAt})
	}
	_, _, perr := a.passwordHash(au.ID)
	oauthIDs, _ := a.creds.OAuthIdentities(au.ID)
	c.JSON(http.StatusOK, H{
		"email":           au.Email,
		"name":            au.Name,
		"emailVerified":   au.EmailVerified,
		"hasPassword":     perr == nil,
		"passkeysEnabled": a.wauthn != nil,
		"passkeys":        views,
		"oauth":           oauthIDs,          // linked social/OIDC providers, for unlink UI
		"sessionsEnabled": a.sessions != nil, // whether the "your devices" endpoints are available
	})
}

// signInMethods counts a user's independent sign-in methods: a password, each passkey, and each linked
// OAuth provider. Used to refuse removing the LAST one (which would lock the user out).
func (a *Authenticator) signInMethods(userID string) (total int) {
	if _, _, perr := a.passwordHash(userID); perr == nil {
		total++
	}
	pks, _ := a.creds.Passkeys(userID)
	total += len(pks)
	ids, _ := a.creds.OAuthIdentities(userID)
	total += len(ids)
	return total
}

// AccountSetPassword (POST /auth/api/account/password) sets or changes the signed-in user's
// password. If one already exists, the current password is required.
func (a *Authenticator) AccountSetPassword(c *reqCtx) {
	au, err := a.currentAuthUser(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, H{"error": "unauthenticated"})
		return
	}
	var body struct{ Current, New string }
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, H{"error": "invalid request"})
		return
	}
	if hash, _, perr := a.passwordHash(au.ID); perr == nil {
		// Checking the current password is a password guess: throttled and audited like /auth/reauth.
		if (a.ipLimiter != nil && !a.ipLimiter.Allow("reauth:"+c.rateIP())) ||
			(a.acctLimiter != nil && !a.acctLimiter.Allow("reauth:"+au.Sub)) {
			c.tooMany("too many attempts — wait and try again")
			return
		}
		if bcrypt.CompareHashAndPassword([]byte(hash), []byte(body.Current)) != nil {
			a.creds.RecordAudit(au.ID, au.Email, c.ClientIP(), "password", "password_change", false, "")
			c.JSON(http.StatusForbidden, H{"error": "current password is incorrect"})
			return
		}
	} else if !a.factorChangeAllowed(c, au) {
		// A first password is a new factor (see factorChangeAllowed): a TOTP user steps up first.
		c.JSON(http.StatusForbidden, H{"error": "reauth_required"})
		return
	}
	if msg := a.passwordPolicyError(c.Request.Context(), body.New, au.Email); msg != "" {
		c.JSON(http.StatusBadRequest, H{"error": msg})
		return
	}
	sc := a.sessionOf(c) // read before the change: without a SessionStore, the change ends it
	hash, herr := hashPassword(body.New)
	if herr != nil || a.creds.SetPasswordHash(au.ID, hash, "bcrypt") != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "could not update password"})
		return
	}
	// The other sessions end (a changed password is often a response to a stolen one), and so do the
	// grants given to OAuth clients; this session stays.
	eerr := a.endGrants(au.Sub)
	if sc != nil {
		_, rerr := a.revokeOtherSessions(au.Sub, sc.SID)
		eerr = errors.Join(eerr, rerr)
		if sc.AccountMark != "" { // the new password's mark, or this session would end too
			merr := a.markSession(sc, au.ID)
			if merr == nil {
				merr = a.remint(c, sc)
			}
			if merr != nil { // the password is changed: the user signs in again
				a.log().Error("authx: could not keep the session of a user who changed their password", "error", merr)
			}
		}
	}
	a.cancelPendingEmailChange(au.ID)
	a.accessEnded(au, "", AccessEndPasswordChanged)
	a.creds.RecordAudit(au.ID, au.Email, c.ClientIP(), "password", "password_changed", true, "")
	a.notifySecurityChange(au, noticePasswordChanged)
	if eerr != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "Your password has been changed, but your other devices could not all be signed out. Sign them out from your account."})
		return
	}
	c.JSON(http.StatusOK, H{"ok": true})
}

// PasskeyRemove (DELETE /auth/api/passkeys/:id) deletes one of the user's passkeys, refusing
// to remove their last remaining sign-in method.
func (a *Authenticator) PasskeyRemove(c *reqCtx) {
	au, err := a.currentAuthUser(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, H{"error": "unauthenticated"})
		return
	}
	id, ok := paramID(c, "id")
	if !ok {
		return
	}
	// Refuse to remove the last sign-in method across ALL kinds (password + passkeys + OAuth), not just
	// passkeys — otherwise an OAuth-only user could delete their only passkey and be locked out. The
	// check-and-remove is serialized (credMu) so two concurrent removals can't both pass and race to zero.
	a.credMu.Lock()
	last := a.signInMethods(au.ID) <= 1
	if !last {
		err = a.creds.RemovePasskey(au.ID, id)
	}
	a.credMu.Unlock()
	if last {
		c.JSON(http.StatusConflict, H{"error": "add a password or another sign-in method before removing your last one"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "could not remove passkey"})
		return
	}
	a.creds.RecordAudit(au.ID, au.Email, c.ClientIP(), "passkey", "passkey_removed", true, "")
	a.notifySecurityChange(au, noticePasskeyRemoved)
	c.JSON(http.StatusOK, H{"ok": true})
}

// PasskeyRename (POST /auth/api/passkeys/{id}) relabels one of the user's passkeys.
func (a *Authenticator) PasskeyRename(c *reqCtx) {
	au, err := a.currentAuthUser(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, H{"error": "unauthenticated"})
		return
	}
	id, ok := paramID(c, "id")
	if !ok {
		return
	}
	var body struct{ Name string }
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, H{"error": "invalid request"})
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" || len(name) > 64 {
		c.JSON(http.StatusBadRequest, H{"error": "name must be 1–64 characters"})
		return
	}
	if err := a.creds.RenamePasskey(au.ID, id, name); err != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "could not rename passkey"})
		return
	}
	c.JSON(http.StatusOK, H{"ok": true})
}

// OAuthUnlink (DELETE /auth/api/identities/{provider}) removes a linked social/OIDC identity, refusing
// to strip the user's last sign-in method. Not step-up gated (parity with PasskeyRemove, and so an
// OAuth-only user with two providers can still unlink one).
func (a *Authenticator) OAuthUnlink(c *reqCtx) {
	au, err := a.currentAuthUser(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, H{"error": "unauthenticated"})
		return
	}
	provider := c.Param("provider")
	ids, _ := a.creds.OAuthIdentities(au.ID)
	linked := slices.Contains(ids, provider)
	if !linked {
		c.JSON(http.StatusNotFound, H{"error": "no such linked account"})
		return
	}
	// Serialized check-and-remove (see PasskeyRemove) so concurrent unlinks can't strip the last method.
	a.credMu.Lock()
	last := a.signInMethods(au.ID) <= 1
	if !last {
		err = a.creds.UnlinkOAuth(au.ID, provider)
	}
	a.credMu.Unlock()
	if last {
		c.JSON(http.StatusConflict, H{"error": "add a password or another sign-in method before unlinking your last one"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "could not unlink account"})
		return
	}
	a.creds.RecordAudit(au.ID, au.Email, c.ClientIP(), "oauth", "unlinked", true, provider)
	a.notifySecurityChange(au, noticeProviderRemoved)
	// Unlinked is disconnected: the provider no longer signs in to this account by email until the user
	// reconnects it (OAuthConnect; see resolveSocialUserFor). The mark from an earlier disconnect is
	// still there; a first one is written, and failing to write it is failing to disconnect.
	if _, perr := a.creds.PeekToken(purposeUnlinkedOAuth, unlinkMark(au.ID, provider)); perr != nil {
		if cerr := a.creds.CreateToken(purposeUnlinkedOAuth, au.ID, au.Email, unlinkMark(au.ID, provider), time.Now().AddDate(100, 0, 0)); cerr != nil {
			c.JSON(http.StatusInternalServerError, H{"error": "the sign-in was removed, but could not be marked disconnected — try again"})
			return
		}
	}
	c.JSON(http.StatusOK, H{"ok": true})
}
