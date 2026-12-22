package authx

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/oauth2"
)

// Identity is the authenticated identity handed to an Authorizer after login.
type Identity struct {
	Subject string
	Email   string
	Name    string
	Groups  []string
	// EmailVerified reports whether THIS login proved the email — the OIDC email_verified claim,
	// a provider-verified social email, or a redeemed in-app token. The reference Authorizer feeds
	// it to the safe account-linking rule (only a proven email may reclaim/adopt another row).
	EmailVerified bool
	// Local marks an identity read back from the CredentialStore — a password, passkey, email link or
	// code, or an already linked social account — rather than asserted by an IdP: its email is the
	// stored one as of the start of the request, so an Authorizer must not write it back (that would
	// undo an email change made meanwhile). The reference Authorizers don't.
	Local bool
}

// Authorizer is an optional post-login hook (e.g. multi-tenant provisioning). It may
// run side effects (create the user's account, accept invites) and returns the role to
// embed in the session, or ErrAccessDenied to refuse the login.
type Authorizer interface {
	Authorize(ctx context.Context, id Identity) (role string, err error)
}

// ErrAccessDenied refuses a login from an Authorizer.
var ErrAccessDenied = errors.New("access denied")

// Authenticator holds the OIDC client wiring. When auth is disabled it is a valid
// no-op value (Enabled() == false) so callers never special-case nil.
type Authenticator struct {
	cfg      Config
	enabled  bool
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	oauth    oauth2.Config
	// endSession is the issuer's RP-initiated logout endpoint, if advertised.
	endSession string
	// authorizer, if set, runs after token verification (multi-tenant provisioning).
	authorizer Authorizer
	// creds backs the in-app auth methods (password/passkey/email/social); nil = OIDC-only.
	creds CredentialStore
	// email sends the in-app auth mails (magic-link/verify/reset); nil = email methods off.
	email Mailer
	// localEnabled mirrors AUTH_LOCAL: in-app methods are wired only when true.
	localEnabled bool
	// Rate limiters for the local auth endpoints (per-IP + per-account); nil until enabled.
	// RateLimiter so consumers can swap in a shared-store backend via SetRateLimiters.
	ipLimiter   RateLimiter
	acctLimiter RateLimiter
	// limiterStop signals the built-in limiters' GC goroutine to exit (see Close); nil unless the
	// in-memory defaults were installed.
	limiterStop chan struct{}
	// wauthn is the WebAuthn relying-party instance for passkeys; nil until configured.
	wauthn *webauthn.WebAuthn
	// Social login OAuth (nil until the provider's client id + secret are set).
	googleOAuth, githubOAuth, facebookOAuth, appleOAuth, discordOAuth *oauth2.Config
	googleVerifier, appleVerifier                                     *oidc.IDTokenVerifier
	appleKey                                                          *ecdsa.PrivateKey // parsed .p8, signs Apple's client-secret JWT
	// oidcSocial holds generic OIDC social providers (Microsoft/Entra + any Config.SocialOIDC),
	// keyed by URL slug. Each is verified like Google (id_token + nonce + azp). Nil = none.
	oidcSocial map[string]*oidcProvider
	// dir backs groups / API keys / admin REST (optional; nil = those features off).
	dir DirectoryStore
	// orgs backs the optional organization layer (active-org sessions, invites, RequireOrgHTTP);
	// nil = orgs off. Also requires creds — memberships are keyed by credential-store user IDs.
	orgs OrgStore
	// orgMu serializes the self-service last-owner checks (demote/remove) so two concurrent removals
	// can't both pass the "don't strip the last owner" check — same process-local trade-off as credMu.
	orgMu sync.Mutex
	// signupMu serializes a signup's password write with a mailbox proof for a store that can't make
	// them atomic itself (see SignupStore). Process-local, like orgMu.
	signupMu sync.Mutex
	// twoFactor backs optional TOTP 2FA + recovery codes (nil = 2FA off).
	twoFactor TwoFactorStore
	// breach optionally screens new passwords against a breach corpus (e.g. HIBP k-anonymity), in
	// addition to the embedded common-password list; nil = embedded list only.
	breach BreachChecker
	// sessions optionally records sessions so they can be revoked server-side (sign-out-everywhere,
	// list/revoke devices, ban-revokes-all); nil = the stateless signed-cookie default.
	sessions SessionStore
	// sessionErrLogged is when a failed session check was last logged (Unix seconds).
	sessionErrLogged atomic.Int64
	// statelessWarned is the one start-up warning about running without a SessionStore.
	statelessWarned sync.Once
	// credMu serializes last-sign-in-method removals (passkey/OAuth unlink) so two concurrent removals
	// can't both pass the "don't strip the last method" check and race to zero credentials. Process-local
	// — sufficient for the typical single-process BFF; a multi-replica deployment needing cross-node
	// atomicity should enforce the invariant in its store. Removals are rare, so one lock is ample.
	credMu sync.Mutex
	// onAccessEnded is the host's OnAccessEnded callback (nil: none).
	onAccessEnded func(AccessEndedEvent)
}

// SetAuthorizer installs an optional post-login authorization hook.
func (a *Authenticator) SetAuthorizer(z Authorizer) { a.authorizer = z }

// SetLogger routes the library's internal warnings and errors to l (nil = slog.Default()). The
// warnings New itself emits (SESSION_SECRET / TRUSTED_PROXIES) fire before this can run — set
// Config.Logger to capture those too.
func (a *Authenticator) SetLogger(l *slog.Logger) { a.cfg.Logger = l }

// log returns the configured logger, resolving slog.Default() at call time when none is set — so a
// later slog.SetDefault is honored, and the zero-value Authenticator (valid by design) can log.
func (a *Authenticator) log() *slog.Logger {
	if a == nil || a.cfg.Logger == nil {
		return slog.Default()
	}
	return a.cfg.Logger
}

// New builds the Authenticator. If auth is not configured it returns a disabled
// (no-op) instance. If it IS configured it performs OIDC discovery against the
// issuer and fails on error — we'd rather refuse to boot than run unprotected when
// auth was intended (fail closed).
func New(ctx context.Context, cfg Config) (*Authenticator, error) {
	// Fail closed: the signed session/flow/CSRF cookies need a strong HMAC key. Whenever auth will
	// mint cookies — OIDC is configured, or a secret was supplied for local/social methods — require
	// SESSION_SECRET to be at least 32 bytes. A short key would silently weaken every signed cookie.
	if (cfg.Issuer != "" && cfg.ClientID != "") || len(cfg.SessionSecret) > 0 {
		if len(cfg.SessionSecret) < 32 {
			return nil, fmt.Errorf("authx: SESSION_SECRET must be at least 32 bytes (got %d)", len(cfg.SessionSecret))
		}
	}
	// __Host- cookies exist only over https: without it every cookie would be refused by the browser.
	if cfg.HostCookies && !strings.HasPrefix(strings.ToLower(cfg.AppURL), "https://") {
		return nil, errors.New("authx: HostCookies (COOKIE_HOST_PREFIX) needs an https APP_URL")
	}
	// Retired verify-only keys must be just as strong as the primary — a short one would be a
	// forgeable trusted signer. Fail closed rather than silently accepting a weak rollover key.
	for i, prev := range cfg.PreviousSessionSecrets {
		if len(prev) > 0 && len(prev) < 32 {
			return nil, fmt.Errorf("authx: PreviousSessionSecrets[%d] must be at least 32 bytes (got %d)", i, len(prev))
		}
	}
	a := &Authenticator{cfg: cfg}
	// SESSION_SECRET_PREVIOUS is comma-split + whitespace-trimmed on intake, so a primary secret carrying
	// a comma or surrounding whitespace (a common env_file / --from-file footgun) won't round-trip
	// byte-for-byte once demoted into the rotation list — silently invalidating exactly the cookies the
	// rollover window exists to preserve. Warn now so it's caught before a rotation, not during one.
	if s := cfg.SessionSecret; len(s) > 0 && (bytes.ContainsRune(s, ',') || len(bytes.TrimSpace(s)) != len(s)) {
		a.log().Warn("authx: SESSION_SECRET contains a comma or surrounding whitespace; it cannot be safely rotated via SESSION_SECRET_PREVIOUS (comma-split + trimmed). Use a comma/whitespace-free secret (base64/hex).")
	}
	// The client IP (for per-IP rate limits) trusts X-Forwarded-For only from TRUSTED_PROXIES; unset, it
	// defaults to the private ranges + loopback. Warn so an operator whose app socket is directly reachable
	// (not only via a proxy) knows a client on a private network could spoof its IP.
	if os.Getenv("TRUSTED_PROXIES") == "" {
		a.log().Warn("authx: TRUSTED_PROXIES is unset — X-Forwarded-For is trusted from the default private ranges (RFC1918 + loopback). Ensure the app is reachable only via your proxy, or set TRUSTED_PROXIES to the proxy address, so clients can't spoof their IP.")
	}
	if cfg.BreachCheckHIBP {
		a.breach = NewHIBPBreachChecker()
	}
	if cfg.Enabled() {
		provider, err := oidc.NewProvider(ctx, cfg.Issuer)
		if err != nil {
			return nil, err
		}
		var meta struct {
			EndSessionEndpoint string `json:"end_session_endpoint"`
		}
		_ = provider.Claims(&meta)
		a.enabled = true
		a.provider = provider
		a.verifier = provider.Verifier(&oidc.Config{ClientID: cfg.ClientID})
		a.oauth = oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			RedirectURL:  cfg.RedirectURL,
			Endpoint:     provider.Endpoint(),
			Scopes:       []string{oidc.ScopeOpenID, "profile", "email", "groups"},
		}
		a.endSession = meta.EndSessionEndpoint
	}
	// Social providers are independent of the primary OIDC issuer (best-effort; a provider
	// stays off if its discovery fails or its credentials are unset).
	a.enableSocial(ctx)
	return a, nil
}

// Enabled reports whether auth is enforced.
func (a *Authenticator) Enabled() bool { return a != nil && a.enabled }

// groupAllowed enforces OIDC_ALLOWED_GROUPS. Empty config = any authenticated user.
func (a *Authenticator) groupAllowed(groups []string) bool {
	if len(a.cfg.AllowedGroups) == 0 {
		return true
	}
	have := make(map[string]struct{}, len(groups))
	for _, g := range groups {
		have[g] = struct{}{}
	}
	for _, allowed := range a.cfg.AllowedGroups {
		if _, ok := have[allowed]; ok {
			return true
		}
	}
	return false
}
