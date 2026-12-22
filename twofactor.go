package authx

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	twoFactorPendingCookie = "sweep_2fa_pending"
	twoFactorPendingTTL    = 5 * time.Minute
	recoveryCodeCount      = 10
)

// TOTPInfo is a user's stored TOTP state. Secret is the base32 shared secret; Enabled is false while
// enrollment is pending (secret set but not yet confirmed with a valid code); LastStep is the most
// recently consumed time-step, used to reject a replayed code.
type TOTPInfo struct {
	Secret   string
	Enabled  bool
	LastStep uint64
}

// TwoFactorStore is OPTIONAL persistence for TOTP + recovery codes. Wire it with SetTwoFactorStore to
// enable two-factor auth. It's separate from CredentialStore so consumers that don't want 2FA are
// unaffected. User ids match CredentialStore. Recovery codes are stored as sha256 hashes; consuming
// one removes it. Secrets should be encrypted at rest by the implementation.
type TwoFactorStore interface {
	TOTP(userID string) (*TOTPInfo, error)            // ErrNoCredential if the user has no TOTP
	SetTOTPSecret(userID, secret string) error        // (re)enroll: store secret, Enabled=false, LastStep=0
	EnableTOTP(userID string) error                   // confirm enrollment
	DisableTOTP(userID string) error                  // remove TOTP + all recovery codes
	SetTOTPLastStep(userID string, step uint64) error // set the enrollment step (no concurrency concern)
	// ClaimTOTPStep atomically records a just-verified time-step ONLY if it advances past LastStep,
	// returning true iff it did. This is the replay guard for login verification: the compare and the
	// write must be one atomic step so two concurrent requests can't both accept the same code.
	ClaimTOTPStep(userID string, step uint64) (bool, error)

	ReplaceRecoveryCodes(userID string, hashes [][]byte) error    // set at enrollment (replaces any existing)
	ConsumeRecoveryCode(userID string, hash []byte) (bool, error) // true if it existed and was removed
	RecoveryCodesRemaining(userID string) (int, error)
}

// SetTwoFactorStore enables optional TOTP two-factor auth + recovery codes. It also installs the
// default rate limiters if none exist yet: the 2FA verify / reauth endpoints throttle a brute-forceable
// 6-digit code space, and those guards would silently no-op in an OIDC/social-only deployment that
// never called SetLocalEnabled. No-op if the consumer already supplied limiters via SetRateLimiters.
func (a *Authenticator) SetTwoFactorStore(s TwoFactorStore) {
	a.twoFactor = s
	a.enableLimiters()
}

// TwoFactorEnabled reports whether 2FA is wired at all (a store is set).
func (a *Authenticator) TwoFactorEnabled() bool { return a != nil && a.twoFactor != nil }

// userHasTOTP reports whether the user has CONFIRMED TOTP (so login must challenge for a code). Only
// ErrNoCredential means "none": a store error is returned, so a failed read never reads as "no second
// factor" and lets a password alone sign in.
func (a *Authenticator) userHasTOTP(userID string) (bool, error) {
	if a.twoFactor == nil {
		return false, nil
	}
	info, err := a.twoFactor.TOTP(userID)
	if err != nil {
		if errors.Is(err, ErrNoCredential) {
			return false, nil
		}
		return false, err
	}
	return info != nil && info.Enabled, nil
}

// --- recovery codes ---

// newRecoveryCodes returns n single-use codes (plaintext, shown to the user ONCE) plus their sha256
// hashes for storage.
func newRecoveryCodes(n int) (codes []string, hashes [][]byte, err error) {
	for range n {
		buf := make([]byte, 10) // 20 hex chars = 80 bits — not brute-forceable even under lax throttling
		if _, err = rand.Read(buf); err != nil {
			return nil, nil, err
		}
		code := hex.EncodeToString(buf)
		codes = append(codes, code)
		hashes = append(hashes, recoveryHash(code))
	}
	return codes, hashes, nil
}

// recoveryHash normalizes a code (trim, lower-case, strip spaces/dashes) then sha256s it, so a code
// entered with incidental formatting still matches.
func recoveryHash(code string) []byte {
	code = strings.ToLower(strings.TrimSpace(code))
	code = strings.NewReplacer(" ", "", "-", "").Replace(code)
	h := sha256.Sum256([]byte(code))
	return h[:]
}

// --- the 2fa-pending cookie: a short-lived signed token that carries the half-authenticated
// identity between the first factor and POST /auth/2fa/verify (so the second step needs no re-auth).

type pendingClaims struct {
	Email     string   `json:"email,omitempty"`
	Name      string   `json:"name,omitempty"`
	Groups    []string `json:"groups,omitempty"`
	DirGroups bool     `json:"dg,omitempty"` // see SessionClaims.DirGroups
	Role      string   `json:"role,omitempty"`
	Remember  bool     `json:"rm,omitempty"`
	// FirstFactorCred is the WebAuthn credential ID that proved the first factor (a primary passkey
	// login), so passkey-as-2FA can reject the SAME credential as the second factor. Empty otherwise.
	FirstFactorCred []byte `json:"ffc,omitempty"`
	jwt.RegisteredClaims
}

func (a *Authenticator) mintPending(id Identity, dirGroups bool, role string, remember bool, firstFactorCred []byte) (string, error) {
	now := time.Now()
	return signJWT(a.cfg.SessionSecret, pendingClaims{
		Email: id.Email, Name: id.Name, Groups: id.Groups, DirGroups: dirGroups, Role: role, Remember: remember, FirstFactorCred: firstFactorCred,
		Subject:   id.Subject,
		Audience:  jwt.ClaimStrings{audPending},
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(twoFactorPendingTTL)),
	})
}

// completePendingLogin mints the real session from a validated 2fa-pending identity and clears the
// pending cookie — the shared final step for both the TOTP/recovery and passkey second factors.
func (a *Authenticator) completePendingLogin(c *reqCtx, pc *pendingClaims) error {
	a.clearCookie(c, twoFactorPendingCookie)
	ttl := sessionTTL
	if pc.Remember {
		ttl = rememberTTL
	}
	var uid string
	if a.creds != nil {
		u, e := a.creds.UserBySub(pc.Subject)
		if e != nil && !errors.Is(e, ErrNoUser) {
			return e // as in completeLogin: a failed read ends the login
		}
		if blocked, msg := u.loginBlocked(); blocked {
			return loginBlockedError{msg}
		}
		if u != nil {
			uid = u.ID
		}
	}
	// Active-org enrichment (see completeLogin) — re-derived here because the pending cookie
	// deliberately carries only the half-authenticated identity, not org state.
	var orgID, orgRole string
	if a.orgs != nil && uid != "" {
		orgID, orgRole = a.defaultOrgClaims(uid)
	}
	sid := a.newSessionID()
	claims := SessionClaims{
		Email: pc.Email, Name: pc.Name, Groups: pc.Groups, DirGroups: pc.DirGroups, Role: pc.Role, SID: sid, Org: orgID, OrgRole: orgRole,
	}
	if err := a.markSession(&claims, uid); err != nil {
		return err
	}
	session, err := mintSessionWith(a.cfg.SessionSecret, claims, pc.Subject, time.Now(), ttl)
	if err != nil {
		return err
	}
	// Record before the cookie (see completeLogin) so a lost store write fails the second-factor step.
	if rerr := a.recordSession(c.Request, sid, pc.Subject, uid, ttl); rerr != nil {
		return rerr
	}
	a.setCookie(c, sessionCookie, session, int(ttl/time.Second))
	a.issueCSRF(c)
	return nil
}

func (a *Authenticator) parsePending(token string) (*pendingClaims, error) {
	if token == "" {
		return nil, errors.New("no 2fa-pending cookie")
	}
	var c pendingClaims
	if err := parseJWTMulti(a.verifySecrets(), token, &c, audPending); err != nil {
		return nil, err
	}
	if c.Subject == "" {
		return nil, errors.New("2fa-pending missing subject")
	}
	return &c, nil
}
