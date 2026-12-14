package authx

// Access-ended hook: the library tells the host when it has ended what acts as a user, so the host
// can end what it keeps itself (credentials of its own, such as device tokens; connections it holds
// open; caches). The library ends its own sessions, OAuth grants and pending
// email change; it can't reach the host's tables.

// AccessEnd says why the library ended a user's access (see OnAccessEnded).
type AccessEnd string

const (
	// AccessEndPasswordReset: the user reset their password with an emailed link, which is how an
	// account is taken back.
	AccessEndPasswordReset AccessEnd = "password_reset"
	// AccessEndPasswordChanged: the signed-in user set or changed their own password
	// (POST /auth/api/account/password), which ends their other sessions; this one goes on. A
	// changed password is often a response to a stolen one.
	AccessEndPasswordChanged AccessEnd = "password_changed"
	// AccessEndAdminPassword: an operator set the user's password (POST /auth/admin/users/{id}/password).
	AccessEndAdminPassword AccessEnd = "admin_password"
	// AccessEndAdminSignOut: an operator signed the user out everywhere
	// (POST /auth/admin/users/{id}/sessions/revoke).
	AccessEndAdminSignOut AccessEnd = "admin_sign_out"
	// AccessEndSignOutOthers: the user signed out their other sessions
	// (POST /auth/api/sessions/revoke-others). Their current session goes on.
	AccessEndSignOutOthers AccessEnd = "sign_out_others"
	// AccessEndBanned: an operator banned the user (POST /auth/admin/users/{id}/ban).
	AccessEndBanned AccessEnd = "banned"
	// AccessEndDisabled: an operator disabled the user (POST /auth/admin/users/{id}/disabled).
	AccessEndDisabled AccessEnd = "disabled"
	// AccessEndDeleted: the account was deleted, by its user or by an operator. The user is gone
	// from the library's tables when the hook runs.
	AccessEndDeleted AccessEnd = "deleted"
	// AccessEndTakeover: an unverified account passed to whoever proved its mailbox (a link, an
	// emailed code, an invite, or a provider's verified email). Whatever its earlier holder could
	// sign in with was not theirs to keep.
	AccessEndTakeover AccessEnd = "takeover"
)

// AccessEndedEvent is what OnAccessEnded's callback gets.
type AccessEndedEvent struct {
	UserID string // AuthUser.ID
	Sub    string // AuthUser.Sub ("" when the user could not be read)
	Email  string // AuthUser.Email ("" when the user could not be read)
	Reason AccessEnd
}

// OnAccessEnded registers fn, called after the library ends a user's access for one of the
// AccessEnd reasons, once the library's own part (sessions, OAuth grants, the account itself) is
// done. A host revokes there what it keeps itself: credentials of its own, open connections.
// Set it at startup, before serving; nil turns it off.
//
// fn runs synchronously, on the request that ended the access, so keep it short and don't let it
// block on the network; it can't fail the request. The reason tells it what happened, so it can choose
// (signing out other sessions, say, may leave a credential of the host's alone; a password reset
// should not).
//
// Deprovisioning by scim and ldapsync writes the directory store directly and does not call fn; the
// account is disabled, so a host that checks the user at each sign-in (UserBySub and its Disabled and
// Banned fields) refuses it there.
func (a *Authenticator) OnAccessEnded(fn func(AccessEndedEvent)) { a.onAccessEnded = fn }

// accessEnded calls the OnAccessEnded callback, if any, for u (or, when u could not be read, for
// userID alone).
func (a *Authenticator) accessEnded(u *AuthUser, userID string, why AccessEnd) {
	fn := a.onAccessEnded
	if fn == nil {
		return
	}
	e := AccessEndedEvent{UserID: userID, Reason: why}
	if u != nil {
		e.UserID, e.Sub, e.Email = u.ID, u.Sub, u.Email
	}
	if e.UserID == "" {
		return
	}
	fn(e)
}
