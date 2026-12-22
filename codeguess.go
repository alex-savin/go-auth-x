package authx

import (
	"strings"
	"time"
)

// Guessing a six-digit code. The rate limits allow ten tries per account in 15 minutes, in memory and
// per process: nothing to a person, but close to a thousand a day to someone who keeps at it. These
// bound a day, from the failures on record, on every replica and across restarts.
const (
	codeFailureWindow = 24 * time.Hour
	// codeFailureNotice wrong codes in the window email the user.
	codeFailureNotice = 10
	// codeFailureCap wrong codes in the window change what a code is worth: an authenticator code is no
	// longer accepted, and emailed sign-in codes get longer (see EmailOTPSend).
	codeFailureCap = 30

	emailCodeDigits     = 6
	emailCodeDigitsLong = 8

	auditTwoFactor = "2fa"
	auditEmailOTP  = "email_otp"
)

// FailureCounter is an optional CredentialStore upgrade (both reference stores implement it). It
// counts the failed attempts RecordAudit recorded with this method since a time: a user's when userID
// is set, else an email address's. The Authenticator uses it to bound guessing at six-digit codes
// over a day. Without it only the rate limits (see SetRateLimiters) do.
type FailureCounter interface {
	RecentMethodFailures(userID, email, method string, since time.Time) (int, error)
}

func (a *Authenticator) codeFailures(userID, email, method string) (int, error) {
	fc, ok := a.creds.(FailureCounter)
	if !ok {
		return 0, nil
	}
	return fc.RecentMethodFailures(userID, email, method, time.Now().Add(-codeFailureWindow))
}

// secondFactor is the outcome of checking a two-factor code.
type secondFactor int

const (
	secondFactorWrong  secondFactor = iota
	secondFactorOK                  // the code is good, and spent
	secondFactorCapped              // not looked at: too many wrong ones today
)

const secondFactorCappedMsg = "too many wrong codes today — use a recovery code or a passkey, or try again tomorrow"

// checkSecondFactor checks an authenticator or recovery code for u and records a wrong one (event
// says where it was entered). After codeFailureCap wrong codes in a day only a recovery code passes:
// it is far too long to guess, so whoever keeps guessing can't lock the user out with it.
func (a *Authenticator) checkSecondFactor(c *reqCtx, u *AuthUser, info *TOTPInfo, code, event string) secondFactor {
	fails, err := a.codeFailures(u.ID, "", auditTwoFactor)
	if err != nil {
		// Not "no failures": the cap doesn't lapse with the store.
		a.log().Error("authx: could not count a user's wrong two-factor codes", "error", err)
		fails = codeFailureCap
	}
	if fails >= codeFailureCap {
		if len(strings.TrimSpace(code)) == totpDigits {
			return secondFactorCapped
		}
		info = &TOTPInfo{} // no secret: nothing but a recovery code matches
	}
	if a.verifySecondFactor(u.ID, info, code) {
		return secondFactorOK
	}
	a.creds.RecordAudit(u.ID, u.Email, c.ClientIP(), auditTwoFactor, event, false, "bad_code")
	if fails+1 == codeFailureNotice {
		a.notifySecurityChange(u, noticeTwoFactorGuessed)
	}
	return secondFactorWrong
}

// emailCodeLength is how long a sign-in code for this address is: longer once many were guessed wrong
// in a day. Refusing codes instead would let anyone lock a user out by typing wrong ones for their
// address; a longer code leaves guessing hopeless and the user able to sign in.
func (a *Authenticator) emailCodeLength(email string) int {
	if n, err := a.codeFailures("", email, auditEmailOTP); err != nil || n >= codeFailureCap {
		return emailCodeDigitsLong
	}
	return emailCodeDigits
}

// emailCodeFailed records a wrong emailed code. It does the same work whether or not the address has
// an account, so that the answer doesn't tell.
func (a *Authenticator) emailCodeFailed(c *reqCtx, email string) {
	fails, ferr := a.codeFailures("", email, auditEmailOTP)
	u, err := a.creds.UserByEmail(email)
	id := ""
	if err == nil {
		id = u.ID
	}
	a.creds.RecordAudit(id, email, c.ClientIP(), auditEmailOTP, "login", false, "bad_code")
	if err == nil && ferr == nil && fails+1 == codeFailureNotice {
		a.notifySecurityChange(u, noticeEmailCodeGuessed)
	}
}
