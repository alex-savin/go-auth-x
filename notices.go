package authx

import "time"

// securityNotice is an email telling a user that how they sign in changed. What the change was is
// said without details an attacker's own input could fill (a passkey's name, say).
type securityNotice struct{ subject, what string }

var (
	noticePasswordChanged  = securityNotice{"Your password was changed", "The password of your account was set or changed"}
	noticePasswordReset    = securityNotice{"Your password was reset", "The password of your account was reset with an emailed link"}
	noticePasswordByAdmin  = securityNotice{"Your password was changed", "An administrator set a new password for your account"}
	noticePasskeyAdded     = securityNotice{"A passkey was added", "A passkey that can sign in to your account was added"}
	noticePasskeyRemoved   = securityNotice{"A passkey was removed", "A passkey was removed from your account"}
	noticeTOTPEnabled      = securityNotice{"Two-factor was turned on", "Two-factor authentication was turned on for your account"}
	noticeTOTPDisabled     = securityNotice{"Two-factor was turned off", "Two-factor authentication was turned off for your account"}
	noticeTwoFactorGuessed = securityNotice{"Wrong two-factor codes for your account", "Several wrong two-factor codes were entered for your account, by someone who had already passed the first step of signing in or was using a signed-in device, most recently"}
	noticeEmailCodeGuessed = securityNotice{"Wrong sign-in codes for your account", "Several wrong emailed sign-in codes were entered for your account, most recently"}
	noticeProviderAdded    = securityNotice{"A sign-in provider was linked", "An outside sign-in provider was linked to your account and can now sign in to it"}
	noticeProviderRemoved  = securityNotice{"A sign-in provider was removed", "An outside sign-in provider was disconnected from your account"}
)

// notifySecurityChange emails u that their sign-in changed, so that a change they didn't make is
// noticed. Only to a verified address (another may not be theirs), off the request, and best-effort:
// the change is made either way. Config.DisableSecurityNotices turns it off.
func (a *Authenticator) notifySecurityChange(u *AuthUser, n securityNotice) {
	if a.cfg.DisableSecurityNotices || a.email == nil || !a.email.Configured() || u == nil || !u.EmailVerified || u.Email == "" {
		return
	}
	to, at := u.Email, time.Now().UTC().Format("2 January 2006, 15:04 UTC")
	go func() {
		_ = a.sendAuthEmail(to, n.subject, n.subject, n.what+" on "+at+". If this was you, there is nothing to do.",
			"Review account", a.baseURL()+"/login",
			"If this wasn't you, reset your password now: that also signs out every device. Then check the passkeys and linked providers of your account.")
	}()
}
