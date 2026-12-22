package authx

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// bcryptCost is the work factor for new password hashes. A variable only so the package's tests can
// lower it (bcrypt_internal_test.go); nothing else changes it.
var bcryptCost = 12

// dummyHash burns ~the same time as a real compare when the account/credential is absent,
// so response timing doesn't leak whether an email is registered.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("timing-equalizer-not-a-real-password"), bcryptCost)

// a tiny embedded set of the most-common breached passwords (NIST 800-63B: block the worst, don't
// impose composition rules). Only entries meeting the 10-char minimum are useful here (shorter ones
// are already rejected by the length check), so every entry is >= 10 chars. A real deployment should
// screen against a full breach corpus (e.g. HIBP) rather than this illustrative set.
var commonPasswords = map[string]bool{
	"1234567890": true, "12345678901": true, "123456789012": true, "qwertyuiop": true,
	"password123": true, "password1234": true, "qwerty12345": true, "1q2w3e4r5t": true,
	"1qaz2wsx3edc": true, "iloveyou123": true, "welcome123": true, "administrator": true,
	"passw0rd123": true, "letmein123": true, "trustno1234": true,
}

// passwordStrengthError returns a user-facing reason a password is unacceptable, or "".
func passwordStrengthError(pw, email string) string {
	if len(pw) < 10 {
		return "password must be at least 10 characters"
	}
	// bcrypt.GenerateFromPassword rejects (does NOT silently truncate) any input over 72 bytes, so cap
	// here — otherwise a 73–200 byte password would pass validation and then fail hashing with an opaque
	// 500 (and, on reset, burn the single-use token). 72 bytes is bcrypt's hard input limit.
	if len(pw) > 72 {
		return "password must be at most 72 characters"
	}
	lower := strings.ToLower(pw)
	if commonPasswords[lower] {
		return "that password is too common — choose another"
	}
	// Only flag the email local-part when it's long enough to be meaningful — a 1-2 char
	// local-part would match almost any password.
	if local := emailLocalPart(email); len(local) >= 4 && strings.Contains(lower, strings.ToLower(local)) {
		return "password must not contain your email address"
	}
	return ""
}

func emailLocalPart(email string) string {
	if i := strings.IndexByte(email, '@'); i > 0 {
		return email[:i]
	}
	return email
}

func hashPassword(pw string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
	return string(b), err
}

// PasswordSignup (POST /auth/password/signup) creates a local, unverified account and emails
// a verification link. Always responds 200 with a generic message (anti-enumeration); it
// never overwrites the password of an existing VERIFIED account.
func (a *Authenticator) PasswordSignup(c *reqCtx) {
	var body struct{ Email, Password, Name string }
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, H{"error": "invalid request"})
		return
	}
	email := normEmail(body.Email)
	if !validEmail(email) {
		c.JSON(http.StatusBadRequest, H{"error": "enter a valid email address"})
		return
	}
	// Rate-limit BEFORE the password policy check: passwordPolicyError may make an outbound HIBP call, so
	// gating first keeps a flood of signup POSTs from each holding an upstream request open.
	if !a.ipLimiter.Allow("signup:" + c.rateIP()) {
		c.tooMany("too many attempts — try again shortly")
		return
	}
	if msg := a.passwordPolicyError(c.Request.Context(), body.Password, email); msg != "" {
		c.JSON(http.StatusBadRequest, H{"error": msg})
		return
	}
	const generic = "Check your email to finish creating your account."

	// existing answers a signup for an account that is verified (or an operator-seeded placeholder its
	// owner claims by signing in): its password is NOT touched. Nudge them to sign in / reset instead,
	// and still answer generically.
	existing := func(u *AuthUser, unusedHash string) {
		// The same cookie a new signup gets, bound to a hash that was never stored (so it keeps no
		// password at verify): its absence would tell a registered address from a new one.
		a.setSignupBinding(c, u.ID, unusedHash)
		base := a.baseURL()
		if a.acctLimiter == nil || a.acctLimiter.Allow("signup-mail:"+email) { // no mail flood to one address
			_ = a.sendAuthEmail(email, "You already have an account",
				"You already have an account",
				"Someone tried to sign up with this email. If it was you, just sign in — or reset your password if you've forgotten it.",
				"Sign in", base+"/login",
				"If you didn't try to sign up, you can ignore this email.")
		}
		a.creds.RecordAudit(u.ID, email, c.ClientIP(), "password", "signup_existing", false, "")
		c.JSON(http.StatusOK, H{"ok": true, "message": generic})
	}

	u, err := a.creds.UserByEmail(email)
	switch {
	case errors.Is(err, ErrNoUser):
		nu, cerr := a.creds.CreateLocalUser(email, clampName(body.Name, maxNameLen))
		if cerr != nil {
			c.JSON(http.StatusInternalServerError, H{"error": "could not create account"})
			return
		}
		u = nu
	case err != nil:
		c.JSON(http.StatusInternalServerError, H{"error": "could not create account"})
		return
	case u.EmailVerified || strings.HasPrefix(u.Sub, "bootstrap:"):
		// Burn a bcrypt hash first so this branch costs ~the same as the new-account path below —
		// otherwise the response time would reveal that the address is already registered.
		burned, _ := bcrypt.GenerateFromPassword([]byte(body.Password), bcryptCost)
		existing(u, string(burned))
		return
	}

	// New or still-unverified account: (re)set the password and send a fresh verify link. The
	// password is unproven until the address is: anyone may sign up with any address, so the verify
	// link keeps it only when opened in THIS browser with THIS password (setSignupBinding); any other
	// mailbox proof drops it (claimMailbox).
	hash, herr := hashPassword(body.Password)
	if herr != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "could not create account"})
		return
	}
	// "Still unverified" was read before the hashing above, long enough ago for the address's owner
	// to have proven the mailbox since: the write is conditional on it still being true.
	set, err := a.setSignupPassword(u.ID, email, hash)
	if err != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "could not create account"})
		return
	}
	if !set {
		existing(u, hash)
		return
	}
	a.setSignupBinding(c, u.ID, hash)
	if a.acctLimiter == nil || a.acctLimiter.Allow("signup-mail:"+email) { // no mail flood to one address
		a.sendVerifyEmail(u.ID, email)
	}
	a.creds.RecordAudit(u.ID, email, c.ClientIP(), "password", "signup", true, "")
	c.JSON(http.StatusOK, H{"ok": true, "message": generic})
}

// Failed password sign-ins in 15 minutes before the account's password login pauses: for everyone, and
// for the owner (see PasswordLogin).
const (
	lockoutFailures      = 5
	ownerLockoutFailures = 30
)

// PasswordLogin (POST /auth/password/login) verifies email+password and starts a session.
func (a *Authenticator) PasswordLogin(c *reqCtx) {
	var body struct {
		Email, Password, Next string
		Remember              bool
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, H{"error": "invalid request"})
		return
	}
	email := normEmail(body.Email)
	ip := c.ClientIP()
	if !a.ipLimiter.Allow("login:" + maskIPForRateLimit(ip)) {
		c.tooMany("too many attempts — try again shortly")
		return
	}
	// Not an address: no account, and nothing worth an audit row (the body may be a megabyte).
	if !validEmail(email) {
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(body.Password))
		c.JSON(http.StatusUnauthorized, H{"error": "incorrect email or password"})
		return
	}
	// Per-account soft lockout from durable failure history. Recovery via the email-link / reset paths
	// stays open regardless. The owner gets a higher threshold, and only where that recovery exists (a
	// mailer): locked out with no other way in, the instance would have no owner — but with no
	// threshold at all, the per-IP limit was all that stood between the owner's password and anyone
	// with enough addresses.
	threshold := lockoutFailures
	if a.isOwnerEmail(email) {
		threshold = ownerLockoutFailures
		if a.email == nil || !a.email.Configured() {
			threshold = 0
		}
	}
	if threshold > 0 {
		fails, ferr := a.creds.RecentFailures(email, time.Now().Add(-15*time.Minute))
		if ferr != nil { // a failed read is not "no failures": the lockout doesn't lapse with the store
			c.JSON(http.StatusInternalServerError, H{"error": "could not sign in — try again shortly"})
			return
		}
		if fails >= threshold {
			c.tooMany("too many attempts — use “email me a sign-in link” instead")
			return
		}
	}

	invalid := func() {
		c.JSON(http.StatusUnauthorized, H{"error": "incorrect email or password"})
	}
	u, err := a.creds.UserByEmail(email)
	if errors.Is(err, ErrNoUser) {
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(body.Password))
		a.creds.RecordAudit("", email, ip, "password", "login", false, "no_user")
		invalid()
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "login failed"})
		return
	}
	hash, _, perr := a.passwordHash(u.ID)
	if errors.Is(perr, ErrNoCredential) {
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(body.Password))
		a.creds.RecordAudit(u.ID, email, ip, "password", "login", false, "no_password")
		invalid()
		return
	}
	if perr != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "login failed"})
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(body.Password)) != nil {
		a.creds.RecordAudit(u.ID, email, ip, "password", "login", false, "bad_password")
		invalid()
		return
	}
	// Transparent rehash: if the stored hash predates the current cost, re-hash the (now known-good)
	// password at bcryptCost so credentials keep pace with policy over time.
	if cost, cerr := bcrypt.Cost([]byte(hash)); cerr == nil && cost < bcryptCost {
		if nh, herr := hashPassword(body.Password); herr == nil {
			_ = a.creds.SetPasswordHash(u.ID, nh, "bcrypt")
		}
	}
	if blocked, msg := u.loginBlocked(); blocked {
		c.JSON(http.StatusForbidden, H{"error": msg})
		return
	}
	if !u.EmailVerified {
		// Correct password but unverified: (re)send the confirmation link so "check your
		// inbox" is truthful. Rate-limited per account to avoid spamming.
		if a.acctLimiter.Allow("verify:" + email) {
			a.sendVerifyEmail(u.ID, email)
		}
		c.JSON(http.StatusForbidden, H{"error": "Please confirm your email — we've sent a fresh confirmation link to your inbox.", "needsVerify": true})
		return
	}
	a.creds.RecordAudit(u.ID, email, ip, "password", "login", true, "")
	tfr, err := a.completeLogin(c, Identity{Subject: u.Sub, Email: u.Email, Name: u.Name, EmailVerified: true, Local: true}, body.Remember, nil)
	if err != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "login failed"})
		return
	}
	if tfr {
		c.JSON(http.StatusOK, H{"twoFactorRequired": true})
		return
	}
	c.JSON(http.StatusOK, H{"ok": true, "next": sanitizeNext(body.Next)})
}

// PasswordResetRequest (POST /auth/password/reset/request) emails a reset link. Always 200.
func (a *Authenticator) PasswordResetRequest(c *reqCtx) {
	var body struct{ Email string }
	_ = c.ShouldBindJSON(&body)
	email := normEmail(body.Email)
	generic := H{"ok": true, "message": "If an account exists for that address, we've sent a reset link."}
	if !validEmail(email) || !a.ipLimiter.Allow("reset:"+c.rateIP()) || !a.acctLimiter.Allow("reset:"+email) {
		c.JSON(http.StatusOK, generic)
		return
	}
	// Off the request path so response timing doesn't reveal whether the account exists.
	go func() {
		u, err := a.creds.UserByEmail(email)
		if err != nil {
			return
		}
		if blocked, _ := u.loginBlocked(); blocked {
			return
		}
		raw, hash := newToken()
		if a.creds.CreateToken(purposePasswordReset, u.ID, email, hash, time.Now().Add(ttlPasswordReset)) != nil {
			return
		}
		link := a.baseURL() + "/reset?token=" + raw
		_ = a.sendAuthEmail(email, "Reset your password", "Reset your password",
			"Click below to choose a new password. This link is valid for 1 hour and can be used once.",
			"Reset password", link, "If you didn't request this, you can ignore this email.")
	}()
	c.JSON(http.StatusOK, generic)
}

// PasswordResetConfirm (POST /auth/password/reset/confirm) redeems a reset token and sets a
// new password. The token proves email control, so we also mark the email verified.
func (a *Authenticator) PasswordResetConfirm(c *reqCtx) {
	var body struct{ Token, Password string }
	if err := c.ShouldBindJSON(&body); err != nil || body.Token == "" {
		c.JSON(http.StatusBadRequest, H{"error": "invalid request"})
		return
	}
	// Validate BEFORE consuming: peek the token so a policy-rejected password doesn't burn the
	// single-use link (which would force the user to request a fresh one for nothing).
	claim, err := a.creds.PeekToken(purposePasswordReset, hashToken(body.Token))
	if err != nil {
		c.JSON(http.StatusBadRequest, H{"error": "this reset link is invalid or has expired"})
		return
	}
	// The link was mailed to an address; if the account has moved to another address since, the old
	// mailbox no longer speaks for it.
	u, uerr := a.creds.UserByEmail(claim.Email)
	if uerr != nil || u.ID != claim.UserID {
		c.JSON(http.StatusBadRequest, H{"error": "this reset link is invalid or has expired"})
		return
	}
	if msg := a.passwordPolicyError(c.Request.Context(), body.Password, claim.Email); msg != "" {
		c.JSON(http.StatusBadRequest, H{"error": msg})
		return
	}
	// Password is acceptable — now atomically consume the token (single-use) and set the password.
	if _, err := a.creds.ConsumeToken(purposePasswordReset, hashToken(body.Token)); err != nil {
		c.JSON(http.StatusBadRequest, H{"error": "this reset link is invalid or has expired"})
		return
	}
	hash, herr := hashPassword(body.Password)
	if herr != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "could not update password"})
		return
	}
	// The link proved the mailbox. Verify the address BEFORE setting the password: a signup in flight
	// writes its password only while the address is unverified, so it can't land on top of this one.
	if !u.EmailVerified {
		if err := a.verifyDroppingPassword(claim.UserID); err != nil {
			c.JSON(http.StatusInternalServerError, H{"error": "could not update password"})
			return
		}
	}
	if a.creds.SetPasswordHash(claim.UserID, hash, "bcrypt") != nil {
		c.JSON(http.StatusInternalServerError, H{"error": "could not update password"})
		return
	}
	u.EmailVerified = true
	// A reset is how someone takes their account back: every session it had ends, whoever holds it,
	// and so do the grants it gave OAuth clients and a change of address it has pending.
	eerr := a.endAllAccess(u, AccessEndPasswordReset)
	a.creds.RecordAudit(claim.UserID, claim.Email, c.ClientIP(), "password", "reset", true, "")
	a.notifySecurityChange(u, noticePasswordReset)
	if eerr != nil {
		// Never "all done" while whoever the account is taken back from may still be signed in.
		c.JSON(http.StatusInternalServerError, H{"error": "Your password has been updated, but devices that were signed in could not be signed out. Request a new reset link and try again."})
		return
	}
	c.JSON(http.StatusOK, H{"ok": true, "message": "Your password has been updated. You can now sign in."})
}

// isOwnerEmail reports whether the email is the configured instance owner (lockout-exempt).
func (a *Authenticator) isOwnerEmail(email string) bool {
	return a.cfg.OwnerEmail != "" && normEmail(email) == a.cfg.OwnerEmail
}
