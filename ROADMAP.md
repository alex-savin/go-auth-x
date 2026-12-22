# go-auth-x roadmap

Direction and planned work for the library. Authoritative usage/feature docs live in the
[README](./README.md); this file tracks what's shipped and what's next.

## Shipped

### v0.20.0 — hardening · behavior changes (see CHANGELOG)

- **Sessions without a `SessionStore`** end when the account is disabled, banned or deleted, or its
  password changes.
- **Six-digit codes** — wrong tries are counted over a day: an email after 10; after 30, authenticator
  codes are refused and emailed codes get 8 digits.
- **`Config.StrictSessions`** refuses sessions the store can't check; without it they go on, logged.
- **Limits** — unused self-registered OAuth clients (`MaxUnusedClients`), 200 resources per SCIM list.
- **CI** — `gosec`, fuzz tests, and the test suite on both reference stores.

### v0.19.0 — security release · behavior changes (see CHANGELOG)

- **SCIM** — a PATCH on `active` is applied in every form an IdP sends it (Entra's string `"False"`
  included), or refused.
- **API keys** — none can create, change or sign out the owner's account, or mint a group it lacks.
- **Ending access** — a failure to end sessions or OAuth grants is reported; a password change and
  signing out others end OAuth grants; a disabled user's cookie opens no organization.
- **`oidcprovider`** — a request continues only in the browser that started it (`AllowOtherBrowser`).
- **`gormstore.WithTOTPKey`** encrypts TOTP secrets; expired tokens are removed.
- **Emails** when a user's sign-in changes (`SECURITY_NOTICES_OFF` turns them off); passkey sign-in is
  throttled.

### v0.18.1 — Sign in with Apple gives the name · fix

- **Apple scopes** are `openid name email`; before, Apple never sent a name, and an account that hid
  its email had only its relay address to show.
- **Stores** keep the stored name when a sign-in asserts none (Apple sends it only on the first
  authorization), as they already keep the stored email.

### v0.18.0 — access-ended hook + gormstore hardening · additive

- **`OnAccessEnded`** — the host is told when the library ends a user's access (a password reset or
  change, an operator's reset or sign-out, a ban, a disable, a deletion, a takeover), with the
  reason, so it can end what it keeps itself.
- **gormstore** — single-use checks (tokens, email codes, signup passwords) are one conditional
  statement each; the OAuth clean-up works on MySQL.
- Dependencies: `golang-jwt/jwt` v5.4.0, `coreos/go-oidc` v3.22.0, `zitadel/oidc` v3.53.2,
  `golang.org/x/crypto` v0.60.0.

### v0.17.0 — passkey step-up for passkey-only accounts · opt-in

- **`PASSKEY_ACCOUNT_STEPUP`** (`Config.PasskeyAccountStepUp`) — a user whose only sign-in method is
  passkeys steps up with one before adding a sign-in method, changing the email address or deleting
  the account; off by default. `GET /auth/config` reports it (`reauth.passkeyForAccount`).
- Dependencies: `golang.org/x/crypto` v0.59.0, `zitadel/oidc` v3.53.0.

### v0.16.0 — step-up with a passkey · additive

- **Passkey step-up** — `POST /auth/reauth/webauthn/begin` + `/finish`: the passkey second-factor
  ceremony with the user taken from the session; user verification required, single-use challenge,
  cloned keys refused, `/auth/reauth`'s attempt budget. `RequireStepUpHTTP` and `StepUpFresh` accept
  it; the library's own account changes still take a password or a code.
- `GET /auth/config` lists the step-up methods on offer (`reauth`).

### v0.15.0 — Go 1.27 + dependencies · requires Go 1.27

- **Go 1.27 is the minimum** (was 1.26); CI tests on 1.27.x and stable.
- **Every dependency on its latest version** — `zitadel/oidc` v3.52.0, `golang.org/x/oauth2` v0.38.0,
  OpenTelemetry v1.47.0, `modernc.org/sqlite` v1.62.0, among others.
- **Go 1.27 idioms** (`go fix`), and the release workflow runs govulncheck on the current Go.

### v0.14.0 — security release · behavior changes (see CHANGELOG)

- **Token and account takeover closed** — the `oidcprovider` callback bound to the user's session; a
  `scim` key or an unproven signup can no longer become a verified account (or the owner); a signup
  in flight can't outlive the mailbox proof; sign-in fails closed on store errors.
- **Authorization tightened** — API keys need the `app` scope at the app's gate, mint nothing wider
  than themselves, and can't act on the owner; org admins grant only built-in roles; impersonation
  sessions only look; a TOTP user adds factors only after a code step-up.
- **Provisioning follows the source** — gormstore group joins return real ids; SCIM fails loudly and
  stays on its own accounts; LDAP removes memberships it no longer lists.
- **Hardening** — open redirect, pending email changes, provider error oracle and request bounds,
  owner lockout threshold, `POST /auth/logout`, opt-in `__Host-` cookies, single-use WebAuthn
  challenges; `SECURITY.md`, pinned CI actions, Dependabot.

### v0.13.0 — security release · behavior changes (see CHANGELOG)

- **Account takeover closed** — signup squatting, SCIM (per-org and global) asserting identities, the
  OIDC callback bypassing the login funnel, OIDC email/subject trust, the 2FA endpoints from a stolen
  session.
- **Sessions end with the account change** — resets, deprovisioning, group removal, rebinding.
- **Hardening** — SCIM `/Bulk` nesting, LDAP adoption, `X-Forwarded-For`, CIMD redirects, org-role
  races, CSRF with a junk Bearer, gate path cleaning, per-address throttles, no credentialed CORS.

### v0.12.1 — demo + security scanning · no library changes

- **`examples/demo`** — a runnable server wiring every surface against the in-memory store; also the
  scan target.
- **`security` workflow** — govulncheck on every change and weekly; OWASP ZAP against the demo: a
  passive baseline on every change, a full active scan weekly and on demand (`.zap/rules.tsv`).

### v0.12.0 — fresh sign-ins, OAuth lifecycle, CI · additive (a `DeleteExpiredOAuth` contract addition)

- **`prompt=login` / `max_age`** honored by the `oidcprovider`: a stale sign-in goes to
  `Config.ReauthURL`; a page that bounces back fails with `login_required`. The session cookie's new
  `auth_time` claim (kept across re-mints) is the sign-in time, also used for ID tokens' `auth_time`.
- **OAuth records go with the user** — `DeleteUser` removes grants, tokens and requests (both
  reference stores); `Provider.RevokeUser`; the clean-up drops grants left without any token.
- **Private logs** — auth emails log a masked address, successes only at Debug.
- **Dependencies** updated (`x/crypto` advisories cleared) and **CI** on every PR: gofmt, tidy,
  vet, race tests on two Go versions, staticcheck, govulncheck. `ldapsync` sync logic now tested.

### v0.11.0 — OIDC provider hardening · additive, with two behavior changes

- **Consent** — without a consent screen only app-registered clients are approved; `New` refuses a
  nil `ConsentURL` with `Registration` or `ClientMetadataDocuments`.
- **Codes single-use across replicas** — the grant's ID is derived from its code, so the store
  refuses a second exchange anywhere; a reused code ends its grant (RFC 6749 §4.1.2).
- **Token liveness** — `Verify`, `/userinfo` and `/introspect` refuse a token whose grant was
  revoked or whose user is disabled, banned or deleted.
- **Sealed signing keys** (AES-GCM under a key derived from `CryptoKey`), throttled and
  deduplicated metadata-document fetches, IPv6 /64 registration limits (`authx.RateLimitKey`).
- **Fixed** — `/userinfo`, `/introspect` and access-token revocation, broken for every go-auth-x
  subject (they contain a colon, which zitadel's token split rejected).
- **Behavior changes** — a reused code (even a client retry) revokes its grant; a custom
  `OAuthStore`'s `CreateOAuthGrant` must refuse an existing ID.

### v0.10.0 — OIDC provider: key rotation, Client ID Metadata Documents · additive (two new `OAuthStore` methods)

- **Signing-key rotation** — keys older than `KeyRotation` (90 days) are replaced by the clean-up;
  retired keys stay published for `KeyGrace`, then are deleted; replicas re-read the keys every few
  minutes; `RotateKeys` forces one. Adds `RetireOAuthSigningKey` / `DeleteOAuthSigningKey` to
  `OAuthStore`.
- **Client ID Metadata Documents** — an https URL as `client_id` (MCP 2025-11-25), fetched with
  SSRF protection (public addresses only, pinned dial), cached in memory, public clients only.
  `private_key_jwt` documents are refused for now.

### v0.9.0 — OAuth/OIDC provider, pluggable logger, batch group membership · additive

- **Embeddable OAuth 2.1 / OIDC provider (`oidcprovider`)** — the planned "be a lightweight IdP",
  shaped for MCP clients as well as satellite services:
  - built on `zitadel/oidc`;
  - the session is the login, and the consent screen is the app's;
  - a pluggable `OAuthStore` (gormstore + memory);
  - RFC 8414 metadata, dynamic registration and resource indicators;
  - opaque access tokens and rotating single-use refresh tokens.

  Still open:
  - `prompt=login` / `max_age` re-authentication.

- **Pluggable logger (`log/slog`)** — `Config.Logger` / `SetLogger` (default `slog.Default()`,
  resolved at log time) replace the hardwired `log.Printf` call sites, keeping the security warnings
  loud; the SCIM server takes its own via `Server.SetLogger`. Speaks the ecosystem standard rather
  than an `authx.Logger` interface — every backend (zap/zerolog/…) bridges to `slog`.
- **Batch group membership** — an optional `BatchGroupStore` (both reference stores implement it) +
  `AddGroupMembers` / `RemoveGroupMembers` with a best-effort per-member fallback. SCIM group
  create / `PUT` / `PATCH` write membership in one batch, and the per-customer org view checks group
  ownership once and validates members in one read — retiring the v0.7 review's N+1 note.

### v0.8.0 — opaque entity IDs (uuid-friendly stores) · [#2](https://github.com/alex-savin/go-auth-x/issues/2) · **BREAKING**

Every public entity ID is now an opaque `string` across the store interfaces — `AuthUser.ID`,
`Group.ID`, `APIKeyInfo.ID`, `Passkey.ID`, `OrgInvite.ID`, `TokenClaim.UserID`,
`SessionRecord.UserID`, and every `uint` id parameter/return on the six store interfaces. The auth
package never parses or does arithmetic on an ID, so a uuid/ULID/KSUID-keyed store passes its IDs
straight through; the reference GORM store keeps its `uint` PKs and converts at its boundary (**no
DB migration**), and SCIM passes member values / the `{id}` path segment through verbatim. Custom
store implementers update their signatures to the `string` id types (see CHANGELOG migration notes).

### v0.7.0 — organizations: org-scoped resources · additive

- **First-class invite records** (`OrgInvite`) — pending invites are listable + revocable; org + role
  bind to the record (nothing tamperable in the accept URL), and re-inviting replaces the pending one.
- **Org-scoped groups** via the optional `OrgDirectoryStore` upgrade interface (type-asserted — a
  custom `DirectoryStore` that doesn't implement it keeps compiling; the features just 501). Per-org
  namespaces (two orgs both own "engineering"), invisible to the global verbs, never in the session
  cookie; gated live by `RequireOrgGroupsHTTP`. Removing a member cascades them out of the org's groups.
- **Org-bound API keys** (`APIKeyInfo.OrgID`) — refused by every global surface (`adminGuard`,
  `ValidateAPIKeyScope`, group merging, `GateHTTP`, empty `RequireGroupsHTTP`); honored only by
  `ValidateOrgAPIKeyScope` for their own org.
- **Per-customer SCIM** — `NewOrgScopedDirectory(dir, orgs, orgID)` presents one org as a
  `DirectoryStore` for `scim.NewServer`: subjects namespaced per org, no cross-tenant email
  adoption/rebind, deprovision = org removal (never the global account; owners refused).
- **Review-hardened** — closed a cross-tenant SCIM email-rebind takeover, the org-key global-gate gap,
  and the owner-deprovision / out-of-scope-group SCIM status codes.

### v0.6.0 — organizations: core · additive

- **`OrgStore`** (fourth optional capability store, `SetOrgStore`; nil = off, zero behavior change) —
  `Org` + per-org role memberships (reserved `owner`/`admin`/`member`, app-extensible). **Users stay
  global** (one account, many orgs), so email uniqueness and the safe account-linking rule are
  untouched — orgs are a layer *above* authentication, not a partition. **Opaque string org IDs from
  day one** (reference stores keep `uint` PKs, convert at the boundary).
- **Active-org sessions** — additive `org`/`orgRole` claims carry the active org only (the membership
  list lives at `/auth/me`, not the cookie); a sole membership auto-activates. `POST /auth/org/switch`
  re-verifies membership and re-mints (SID + remaining TTL preserved). `RequireOrgHTTP(roles…)`
  re-checks membership live, so off-boarding takes effect immediately, not at cookie expiry.
- **Email invites**, self-service member management with a lock-serialized **last-owner guard**, admin
  org CRUD (bypasses the guard as the operator recovery path), and `/auth/me` + `/auth/config` surfacing.
- **GDPR parity** — `DeleteUser` / `DeleteOrg` cascade org memberships (v0.7 extends the org cascade to
  its groups, invites, and org-bound keys).
- **Additive, not breaking** — `OrgStore` and `OrgDirectoryStore` are new *optional* interfaces;
  existing `CredentialStore` / `DirectoryStore` implementations compile and behave unchanged.

### v0.5.0

- **New capabilities** — features that fit a same-origin embedded Go BFF (IdP-shaped / multi-tenant /
  framework-DX items were deliberately left out of scope):
  - **HIBP password-breach check** (pluggable `BreachChecker` + k-anonymity default, fail-open, opt-in).
  - **`SESSION_SECRET` rotation** via a `PreviousSessionSecrets` verify-only list (no mass logout).
  - **Email OTP** (numeric code) alongside the magic link — email-scoped, salted-at-rest, attempt-capped.
  - **Server-side session revocation** (optional `SessionStore`): list/revoke devices, sign-out-everywhere,
    ban-revokes-all.
  - **Self-service account lifecycle**: delete-account (GDPR cascade + audit anonymization) and verified
    change-email; **OAuth unlink** + a cross-method last-sign-in-method guard; **passkey rename**.
  - **Admin verbs**: create-user, set/reset password, hard-delete, time-boxed **ban**, and
    **impersonation** (with an `ImpersonatedBy` marker `adminGuard` refuses).
  - **Hardening quick-wins**: `429 + Retry-After`, IPv6 `/64` rate-limit keying, and a **trusted-origins**
    allow-list layered on top of the CSRF token.
- **BREAKING** — `CredentialStore` / `DirectoryStore` grew methods and a new optional `SessionStore`
  interface was added (see CHANGELOG); `AuthUser` gained ban fields. Both reference stores implement them.

### v0.4.1

- **`/auth/me` local-only fix** — the `Me` handler branched on the OIDC-only `Enabled()` predicate, so
  a local-methods-on / OIDC-off deployment reported `authEnabled:false` and never parsed the session;
  it now treats local-enabled as auth-enabled and reads the session in that mode.

### v0.4.0

- **Security hardening pass** (from a full audit) — fail-closed session signing on a weak/absent
  `SESSION_SECRET`; the account-linking invariant enforced on the primary OIDC callback and gated on a
  proven email before a store rebinds a verified/bootstrap row (with an atomic squatter-reclaim); Sign
  in with Apple's `form_post` callback exempted from CSRF; rate limiters installed with 2FA (throttling
  `/auth/reauth` + `/auth/2fa/disable`); an atomic TOTP replay guard and monotonic WebAuthn sign
  counts; request body-size limits + SCIM filter depth cap; SCIM `active`-defaults-true, strong
  `If-Match`, PATCH group replace/valuePath-remove, and non-leaking errors; LDAP paged search + TLS +
  DN normalization; email URL escaping, SMTP header sanitization, and constant-time send paths.
- **BREAKING** — `TwoFactorStore` gains `ClaimTOTPStep` (atomic replay guard); custom implementations
  must add it.
- **Added** — `Config.BrandName` (email + WebAuthn RP branding), bcrypt rehash-on-login, and
  `Authenticator.Close()` to stop the built-in rate-limiter GC goroutine.

### v0.3.0

- **Social login: Microsoft/Entra + Discord + any OIDC provider** — Microsoft (Entra ID / Azure AD)
  and Discord as named providers, plus a generic `Config.SocialOIDC` registration for any OIDC IdP
  (GitLab, Okta, Auth0, Keycloak, …). `GET /auth/config` reports enabled providers in `socialProviders`.
- **SCIM niceties** — `startIndex`/`count` pagination, `meta.created`/`meta.lastModified`, and full
  `/Schemas` documents + `GET /Schemas/{id}`.

### v0.2.0

- **Two-factor auth (2FA)** — TOTP + single-use recovery codes (RFC 4226/6238, **stdlib, no
  dependency**), login enforcement via a signed `2fa_pending` cookie, **passkey as a second factor**,
  and **step-up / re-auth** (`RequireStepUpHTTP`) for sensitive actions. ([#1])
- **Social login: Apple + Facebook** — Sign in with Apple (ES256 client-secret JWT, `form_post`) and
  Facebook (Graph API + `appsecret_proof`), alongside Google + GitHub. ([#3])
- **SCIM 2.0** — full filter grammar (`eq`/`ne`/`co`/`sw`/`ew`/`gt`/`ge`/`lt`/`le`/`pr` with
  `and`/`or`/`not`, parens, valuePath), sorting, strong ETags, `Location`/`meta.location`,
  `uniqueness` scimType, PATCH validation, `/Bulk`. ([#4])
- **RFC-compliance hardening** — token-audience segregation (closed a 2FA-bypass), WebAuthn
  UV=Required, LDAP StartTLS `ServerName` + no cleartext bind, OIDC `azp`, Bearer
  `401 + WWW-Authenticate`, fail-closed `randToken`, and more (see CHANGELOG).

### v0.1.x

- Zero-framework core (pure `net/http`); password, passkey/WebAuthn (+ QR), magic-link, OIDC, Google +
  GitHub social; GORM + in-memory stores; SMTP mailer; groups + per-group access control; API keys with
  deny-by-default scopes + admin REST API; LDAP sync; SCIM 2.0 (PUT + basic filters + `/Bulk`); the safe
  account-linking + squatter-reclaim rule; `SESSION_SECRET` ≥ 32-byte enforcement.

## Planned

### Organizations — per-org SSO · deferred

The one remaining org-layer item: route sign-in by the invitee's email domain to a per-org IdP
(each org registers its own `SocialOIDC` provider). Explicitly **out of scope until a consumer
demands it** — it's the IdP-shaped edge the README's positioning deliberately avoids; the org core
(v0.6) and org-scoped resources incl. per-customer SCIM (v0.7) are done.

### Also on the list

- **More named social providers** as demand warrants — the generic `Config.SocialOIDC` registration
  already covers any OIDC IdP; named presets (like Microsoft) are added for convenience/quirks.
- **SCIM** — remaining depth: PATCH on complex multi-valued sub-attributes, `/Me`, and richer
  `$ref` handling. Core filters, sorting, ETags, pagination, timestamps, and schemas are done.
- **LDAP sync batching** — `ldapsync` still adds group members one at a time (it reports a per-member
  error and counts memberships); move it onto `AddGroupMembers` if a large directory makes that slow.

---

_Updated 2026-12-21._
