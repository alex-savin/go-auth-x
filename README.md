# go-auth-x

**Go Authentication, eXtended** — a self-contained, batteries-included authentication library for
Go web apps. Embed multi-method auth directly in your service with **no separate identity provider
to run**: one signed, HttpOnly session cookie; the browser never sees a token.

[![Go Reference](https://img.shields.io/badge/go-reference-blue)](https://pkg.go.dev/github.com/alex-savin/go-auth-x)
[![Go Report Card](https://goreportcard.com/badge/github.com/alex-savin/go-auth-x)](https://goreportcard.com/report/github.com/alex-savin/go-auth-x)
[![Release](https://img.shields.io/github/v/release/alex-savin/go-auth-x)](https://github.com/alex-savin/go-auth-x/releases)
[![Go 1.27+](https://img.shields.io/badge/go-1.27%2B-00ADD8)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](./LICENSE)

```go
import authx "github.com/alex-savin/go-auth-x"
```

> Extracted from a production trading platform's backend-for-frontend (BFF). Passwords, passkeys
> (incl. **cross-device QR**), email magic-links, OIDC, social login, and **2FA** (TOTP + passkey +
> step-up) — all behind a single `completeLogin` funnel, plus an optional enterprise directory layer
> (groups, API keys, LDAP, SCIM).

---

## Table of contents

- [Why go-auth-x](#why-go-auth-x)
- [Feature overview](#feature-overview)
- [Install](#install)
- [Quick start](#quick-start)
- [Architecture](#architecture)
- [Configuration](#configuration)
- [Authentication methods](#authentication-methods)
- [HTTP endpoints](#http-endpoints)
- [Directory layer: groups, access control, API keys, LDAP & SCIM](#directory-layer)
- [OAuth 2.1 / OIDC provider](#oauth-21--oidc-provider)
- [Storage: reference stores & writing your own](#storage)
- [Security model](#security-model)
- [Framework support](#framework-support)
- [Testing](#testing)
- [Project layout](#project-layout)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

---

## Why go-auth-x

Most Go auth options force a choice between two extremes:

1. **Run a separate identity provider** (Keycloak, ORY, Auth0). Powerful, but now you
   operate another service, your passkeys live on a different origin, and simple apps inherit a lot
   of moving parts.
2. **Hand-roll it.** A session cookie here, a bcrypt call there, a WebAuthn ceremony you hope you
   got right — and the account-linking edge cases that cause real takeovers.

go-auth-x is the **middle path: a library you embed**. It runs in your process, authenticates users
**directly** with whatever methods you enable, and hands your app one signed session cookie. Because
it's same-origin, **passkeys (including the phone-scanned QR / cross-device flow) just work** — no
IdP hand-off, no "double login page."

**Use go-auth-x when** you want full-featured auth *inside one Go app* without operating an IdP.
**Use a dedicated IdP when** you need centralized SSO across many separate services.

---

## Feature overview

**Authentication methods**
- 🔑 **Passwords** — bcrypt (cost 12), NIST-style policy, constant-time anti-enumeration.
- 🟢 **Passkeys / WebAuthn** — discoverable (usernameless) login, **cross-device QR** (FIDO2 hybrid),
  clone detection, self-service enrollment & removal.
- ✉️ **Email magic-links + OTP** — passwordless sign-in by single-use **link** or 6-digit **numeric code**
  (email-scoped, salted-at-rest, attempt-capped), plus email verification + password reset.
- 🌐 **OIDC client** — Authorization Code + PKCE; consume any OIDC provider (Keycloak, Auth0, …).
- 👥 **Social login** — Google, Apple & Microsoft/Entra (OIDC), GitHub, Facebook & Discord (REST/Graph),
  plus **any OIDC provider** via `Config.SocialOIDC`; verified-email only. Self-service **unlink** — a
  disconnected provider stays disconnected until the user explicitly reconnects it.
- 🔐 **Two-factor (2FA)** — TOTP authenticator apps + single-use recovery codes; **stdlib, no dependency**.
- 🔎 **Breached-password check** — optional **HIBP k-anonymity** screening (`BreachChecker`), fail-open.

**Session & transport**
- 🍪 **BFF sessions** — one HMAC-signed (HS256) HttpOnly cookie; the SPA never handles tokens.
- 🔄 **Key rotation** — `PreviousSessionSecrets` verify-list rotates `SESSION_SECRET` without mass logout.
- 📵 **Revocable sessions** *(optional)* — a pluggable `SessionStore` adds list/revoke-device,
  sign-out-everywhere, and ban-revokes-all over the stateless default.
- 🪝 **Access-ended hook** — `OnAccessEnded` tells the host when the library has ended a user's
  access (a password reset or change, an operator's reset or sign-out, a ban, a disable, a deletion, an
  unverified account taken over), with the reason, so the host ends what it keeps itself.
- 🛡 **CSRF** — double-submit token + optional **trusted-origins** allow-list (defense-in-depth);
  sign-out by `POST`; opt-in **`__Host-` cookies** a sibling subdomain can't plant.
- 🧩 **Framework-agnostic** — mount as an `http.Handler`; net/http middleware for chi/echo/stdlib.

**Account self-service**
- 👤 Change password, **verified change-email**, **delete account** (GDPR cascade), passkey enroll/rename/remove.

**Directory (optional, enterprise tier)**
- 🗂 **Groups** + per-group **access control** middleware.
- 🔐 **API keys** (Bearer, **deny-by-default scopes**) + an **admin REST API**: create/disable/**ban**/delete
  users, set passwords, **impersonate**, list/revoke a user's sessions, manage orgs — every change
  audited with who made it.
- 🏢 **LDAP** sync (memberships follow the directory) and a **SCIM 2.0** provisioning server (filters,
  PATCH, `/Bulk`, ETags, pagination).
- 🏬 **Organizations (multi-tenant orgs)** — per-org roles, an active-org session claim + switching,
  **email invites** (listable/revocable records), `RequireOrgHTTP` middleware, admin org CRUD, and
  **org-scoped resources**: per-org groups + org-bound API keys unlocking **per-customer SCIM**.

**Operational**
- 🚦 Rate limiting + soft lockout (**`429 + Retry-After`**, IPv6 `/64` keying), trusted-proxy-aware client IP.
- 🧪 Reference **GORM** and **in-memory** stores; swap in your own via small interfaces.
- 🛰 **OAuth 2.1 / OIDC provider** (`oidcprovider`) — let other apps and AI assistants (MCP) ask your
  users for access, with your consent screen.

---

## Install

```bash
go get github.com/alex-savin/go-auth-x
```

Requires **Go 1.27+**. Sub-packages:

| Import | Purpose |
|---|---|
| `github.com/alex-savin/go-auth-x` | The auth engine (`authx`) |
| `github.com/alex-savin/go-auth-x/store/gormstore` | Reference GORM `CredentialStore` + `DirectoryStore` |
| `github.com/alex-savin/go-auth-x/store/memory` | Zero-dependency in-memory store (tests/demos) |
| `github.com/alex-savin/go-auth-x/mailer` | SMTP (STARTTLS) `Mailer` |
| `github.com/alex-savin/go-auth-x/ldapsync` | LDAP/AD → directory sync |
| `github.com/alex-savin/go-auth-x/scim` | SCIM 2.0 provisioning server |
| `github.com/alex-savin/go-auth-x/oidcprovider` | Embeddable OAuth 2.1 / OIDC provider |

---

## Quick start

The library is **pure `net/http`** — no framework dependency. Mount `Handler()` in any mux (net/http,
chi, echo, …) and gate your own routes with the provided middleware.

```go
package main

import (
	"context"
	"log"
	"net/http"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	authx "github.com/alex-savin/go-auth-x"
	"github.com/alex-savin/go-auth-x/mailer"
	"github.com/alex-savin/go-auth-x/scim"
	"github.com/alex-savin/go-auth-x/store/gormstore"
)

func main() {
	db, _ := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	store, _ := gormstore.New(db) // migrates the authx_* tables

	cfg := authx.ConfigFromEnv() // SESSION_SECRET (>=32B), APP_URL, OWNER_EMAIL, OIDC_*, GOOGLE_*, ...
	authn, err := authx.New(context.Background(), cfg)
	if err != nil {
		log.Fatal(err)
	}
	authn.SetCredentialStore(store)         // persistence
	authn.SetDirectoryStore(store)          // optional: groups / API keys / admin API
	authn.SetTwoFactorStore(store)          // optional: TOTP 2FA + recovery codes
	authn.SetSessionStore(store)            // optional: revocable sessions (list/revoke devices, sign-out-everywhere)
	authn.SetBreachChecker(authx.NewHIBPBreachChecker()) // optional: HIBP password-breach screening (or HIBP_BREACH_CHECK=true)
	authn.SetMailer(mailer.FromEnv())       // optional: enables magic-link / email-OTP / verify / reset
	authn.SetAuthorizer(store.Authorizer()) // safe identity upsert (wrap to add provisioning)
	authn.SetLocalEnabled(true)             // turn on password + passkey + email
	authn.OnAccessEnded(func(e authx.AccessEndedEvent) { // optional: end what your app keeps for the user
		log.Printf("access ended for %s: %s", e.UserID, e.Reason)
	})

	mux := http.NewServeMux()
	mux.Handle("/auth/", authn.Handler()) // /auth/* (JSON + ceremony endpoints; you own the UI)
	mux.Handle("/scim/v2/", http.StripPrefix("/scim/v2", // optional SCIM provisioning
		scim.NewServer(store, func(t string) bool { return authn.ValidateAPIKeyScope(t, "scim") }).Handler()))

	// your app, gated by session + CSRF; restrict sensitive routes by group:
	app := http.NewServeMux()
	app.Handle("/admin", authn.RequireGroupsHTTP("admins")(http.HandlerFunc(adminHandler)))
	mux.Handle("/", authn.GateHTTP(authn.CSRFHTTP(app)))

	log.Fatal(http.ListenAndServe(":8080", mux))
}

// inside any gated handler:
//   sub, email, ok := authx.SessionFromRequest(r)
//   groups := authx.GroupsFromRequest(r)
```

> **You provide the login UI.** The library serves JSON + the WebAuthn/OIDC ceremony endpoints under
> `/auth/*`; your app renders the login/register pages and calls them (see [HTTP endpoints](#http-endpoints)).

To see every surface wired together — passwords, passkeys, email links and codes, 2FA, organizations,
the admin API, SCIM and the OAuth/OIDC provider, against the in-memory store — run the demo:
`go run ./examples/demo` (http://127.0.0.1:8080; emails are printed to the log).

---

## Architecture

go-auth-x is a **backend-for-frontend**. The single-page app talks only to your backend; the backend
holds all secrets and issues one signed cookie.

```mermaid
flowchart LR
    SPA["Browser / SPA<br/>one signed cookie · never a token"]

    subgraph app["Your Go app — go-auth-x embedded"]
      direction TB
      MW["Middleware<br/>Gate · CSRF · RequireGroups"]
      PW["password"]
      PK["passkey / QR"]
      MK["email link / code"]
      OI["OIDC"]
      SO["social"]
      FUN(["completeLogin — the one funnel<br/>run Authorizer · add groups · mint cookie + CSRF"])
      MW --> PW & PK & MK & OI & SO
      PW & PK & MK & OI & SO --> FUN
    end

    subgraph seams["Seams — small interfaces you implement"]
      direction TB
      AZ["Authorizer<br/>post-login hook"]
      CS["CredentialStore"]
      DS["DirectoryStore<br/>optional · groups · API keys · admin"]
      MR["Mailer"]
      RL["RateLimiter"]
    end

    subgraph ext["External"]
      direction TB
      IDP["OIDC · Google · Apple · Microsoft/Entra<br/>GitHub · Facebook · Discord · any OIDC"]
      DB[("Postgres — gormstore<br/>or in-memory")]
      SMTP["SMTP"]
      LDAP["LDAP · AD · SCIM push"]
    end

    SPA <-->|"session cookie · HS256"| MW
    OI <-->|"auth code + PKCE"| IDP
    SO <--> IDP
    FUN --> AZ & CS & DS
    MK --> MR
    MW -.->|"rate-limit /auth"| RL
    CS --> DB
    DS --> DB
    DS <-->|"sync / provision"| LDAP
    MR --> SMTP
```

**The funnel.** Password, passkey, magic-link, email-code, OIDC, and social logins all end in **one**
`completeLogin` — which runs the `Authorizer`, enriches the session with the user's groups, mints the
cookie, and issues a CSRF token. No sign-in method can mint a session that skips your provisioning or
the disabled/verified gates. (Two things mint a session without it, neither a sign-in: an operator's
impersonation, which is marked and short-lived, and the active-org switch, which re-mints the session
it already has.)

**The seams** (all small interfaces, so you control storage and policy):

| Interface | Responsibility | Reference impl |
|---|---|---|
| `CredentialStore` | persist users, passwords, passkeys, tokens, OAuth identities | `gormstore`, `memory` |
| `Authorizer` | post-login hook: identity upsert (+ your provisioning) | `store.Authorizer()` |
| `Mailer` | send auth emails | `mailer` (SMTP) |
| `DirectoryStore` *(optional)* | groups, membership, API keys, admin user mgmt | `gormstore`, `memory` |
| `SessionStore` *(optional)* | server-side sessions: revocation, device list | `gormstore`, `memory` |
| `TwoFactorStore` *(optional)* | TOTP secrets + recovery codes | `gormstore`, `memory` |
| `OrgStore` *(optional)* | organizations, memberships, invites | `gormstore`, `memory` |
| `OAuthStore` *(optional)* | the `oidcprovider`'s clients, grants, tokens, keys | `gormstore`, `memory` |
| `RateLimiter` / `BreachChecker` *(optional)* | shared-store limits; password-breach screening | in-memory; HIBP |

---

## Configuration

`authx.ConfigFromEnv()` reads the environment; or build `authx.Config{}` yourself. Local methods are
turned on with `SetLocalEnabled(true)`; email methods activate when a `Mailer` is set; each social
provider activates when its client id + secret are present.

| Env var | Config field | Notes |
|---|---|---|
| `SESSION_SECRET` | `SessionSecret` | **Required, ≥ 32 bytes.** HMAC key for the session/flow/CSRF cookies. |
| `SESSION_SECRET_PREVIOUS` | `PreviousSessionSecrets` | Comma-separated retired keys, accepted for **verification only**, so `SESSION_SECRET` rotates without mass logout. Each ≥ 32 bytes; drop after one TTL window. |
| `APP_URL` | `AppURL` | Public origin, e.g. `https://app.example.com`. Used for email links + redirects. |
| `TRUSTED_ORIGINS` | `TrustedOrigins` | Comma-separated extra origins allowed on state-changing requests (defense-in-depth atop the CSRF token; `AppURL` is always allowed). Fails open when absent. |
| `HIBP_BREACH_CHECK` | `BreachCheckHIBP` | `true` wires the default HIBP k-anonymity password-breach checker (fail-open). Or call `SetBreachChecker`. |
| `OWNER_EMAIL` | `OwnerEmail` | Gates the admin API via session. Its password login pauses after 30 failed attempts in 15 minutes when a mailer is configured (5 for everyone else); never when there is no other way in. |
| `BRAND_NAME` | `BrandName` | Product name shown in auth emails and the default WebAuthn RP display name (default `go-auth-x`). |
| `COOKIE_SECURE` | `CookieSecure` | Force the `Secure` flag (also auto-on when `APP_URL` is `https`, under TLS, or with `X-Forwarded-Proto: https`). |
| `COOKIE_HOST_PREFIX` | `HostCookies` | Send every cookie under a `__Host-` name (`__Host-sweep_session`, `__Host-sweep_csrf`, …), always `Secure`, so a sibling subdomain can't plant one. Needs an https `APP_URL`. Off by default: turning it on signs everyone out once, and the SPA reads the CSRF cookie under its new name (`csrfCookie` in `GET /auth/config`). |
| `LOGOUT_POST_ONLY` | `DisableGetLogout` | Turn off `GET /auth/logout`, leaving `POST /auth/logout` (with the CSRF token): a GET lets any page sign a user out. |
| `PASSKEY_ACCOUNT_STEPUP` | `PasskeyAccountStepUp` | Make a user whose only sign-in method is passkeys step up with one before adding a sign-in method, changing the email address or deleting the account (`GET /auth/config` → `reauth.passkeyForAccount`). Off by default: the SPA must answer `403 reauth_required` with a passkey step-up. |
| `SESSION_STRICT` | `StrictSessions` | Refuse sessions that can't be checked because the store fails (after one retry). Off by default: during an outage sessions go on, including ones that were signed out. |
| `SECURITY_NOTICES_OFF` | `DisableSecurityNotices` | Turn off the emails that tell a user their sign-in changed (a password set, changed or reset; a passkey or linked provider added or removed; two-factor turned on or off) or that many wrong codes were entered. They are sent, to a verified address, whenever a mailer is configured. |
| `OIDC_ISSUER` | `Issuer` | Enables the OIDC client (with `OIDC_CLIENT_ID`). |
| `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | `ClientID` / `ClientSecret` | Confidential OIDC client. |
| `OIDC_REDIRECT_URL` | `RedirectURL` | e.g. `https://app.example.com/auth/callback`. |
| `OIDC_ALLOWED_GROUPS` | `AllowedGroups` | Comma-sep allow-list; empty = any authenticated user. |
| `OIDC_ASSUME_VERIFIED` | `OIDCAssumeVerified` | Trust the issuer's email when the id_token omits `email_verified` (single trusted IdP only). Default off → require the claim. |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | `GoogleClientID` / `…Secret` | Enables Google login. |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | `GitHubClientID` / `…Secret` | Enables GitHub login. |
| `FACEBOOK_CLIENT_ID` / `FACEBOOK_CLIENT_SECRET` | `FacebookClientID` / `…Secret` | Enables Facebook login. |
| `APPLE_CLIENT_ID` `APPLE_TEAM_ID` `APPLE_KEY_ID` `APPLE_PRIVATE_KEY` | `AppleClientID` / `…TeamID` / `…KeyID` / `…PrivateKey` | Sign in with Apple (Services ID, Team ID, Key ID, `.p8` PEM). Requires HTTPS. |
| `MICROSOFT_CLIENT_ID` / `MICROSOFT_CLIENT_SECRET` / `MICROSOFT_TENANT` | `MicrosoftClientID` / `…Secret` / `…Tenant` | Microsoft / Entra ID login. **Pin `MICROSOFT_TENANT` to a single tenant GUID / verified domain to enable sign-in** — the default `common` (and `organizations`, `consumers` or its id `9188040d-…`) is multi-tenant, where the token email is attacker-controllable (nOAuth) and therefore **not trusted**, so those sign-ins are refused. |
| `DISCORD_CLIENT_ID` / `DISCORD_CLIENT_SECRET` | `DiscordClientID` / `…Secret` | Enables Discord login (verified email required). |
| `MICROSOFT_STRICT_EMAIL_VERIFIED` | `MicrosoftStrictEmailVerified` | For a **pinned single tenant**, also require an explicit `email_verified` rather than trusting the tenant-owned address (default off). Has no effect in multi-tenant mode, where the email is never trusted. |
| — (programmatic) | `SocialOIDC []SocialOIDCProvider` | Register any OIDC IdP (GitLab, Okta, Auth0, Keycloak, …) as a social login. |
| — (programmatic) | `Logger *slog.Logger` | Receives internal warnings + errors (boot warnings, failed emails, admin-API store errors). Default `slog.Default()`. `SetLogger` swaps it after `New`; set the field to also capture `New`'s own warnings. |
| `TRUSTED_PROXIES` | — (`authx.TrustedProxies()`) | CSV of proxy CIDRs; default = private ranges (IPv4 + IPv6) + loopback. **Set it to your proxy's address** wherever a client can reach the app from a private address without passing that proxy — such a client otherwise picks its own IP. |
| — (programmatic) | `OrgAdminMayGrant func(role string) bool` | Which custom org roles an org admin may grant. Default: none — only owners grant roles other than `admin` and `member`. |
| `WEBAUTHN_RPID` / `WEBAUTHN_RP_NAME` | — | Override the passkey relying-party id/name (default: app host). |
| `SMTP_HOST` `SMTP_PORT` `SMTP_USER` `SMTP_PASS` `SMTP_FROM` | — (`mailer.FromEnv()`) | STARTTLS sender. |

Boot **fails closed** if auth is active and `SESSION_SECRET` is shorter than 32 bytes.

---

## Authentication methods

### Passwords
`POST /auth/password/signup` → creates an unverified user and emails a verification link. Anyone can
sign up with any address, so the password is unproven until the mailbox is: the verify link keeps it
only when opened **in the browser that signed up** (a signed `sweep_signup` cookie binds the two);
opened elsewhere — or replaced by a magic link / email code — it signs the mailbox owner in and drops
the unproven password (they set their own). A signup never touches a verified account.
`POST /auth/password/login` → verifies bcrypt, requires a verified email, mints the session. NIST-style
policy (length + breach/email-localpart checks), constant-cost dummy-hash on unknown users to defeat
enumeration, and a transparent rehash-on-login path that upgrades stored hashes when the bcrypt cost
is raised (algorithm recorded via a stored tag).

### Passkeys / WebAuthn (incl. cross-device QR)
Same-origin WebAuthn — no IdP hop. **Registration requires a discoverable (resident) credential and
does not pin `authenticatorAttachment`**, so an enrolled passkey works passwordless *and* cross-device.
**Login is discoverable (usernameless)**, which is exactly what makes the browser offer "use a phone
or tablet" → a **QR code** (FIDO2 hybrid transport). Sign-count **clone detection** rejects copied
authenticators. A ceremony's state lives in a short-lived signed cookie and its challenge is
**single-use** (recorded as spent, so a captured response can't be replayed); the relying-party id is
fixed config.

### Email magic-links
`POST /auth/email/request` emails a one-time sign-in link; `GET /auth/email/login` redeems it (and marks
the email verified). Same machinery powers email verification and password reset. All tokens are 256-bit,
**sha256-at-rest**, **single-use** (atomic redemption), per-purpose TTL, with always-200 anti-enumeration,
and sign in only the account they were mailed for. `POST /auth/email-otp/send` + `/verify` do the same
with a 6-digit code instead of a link (attempt-capped, throttled per address). After 30 wrong codes
for an address in a day its new codes have 8 digits, so let the input take both; nobody is locked out. The post-login `next`
is kept to a local path.

### OIDC
`GET /auth/login` runs Authorization Code + **PKCE (S256)** with `state` + `nonce`; `GET /auth/callback`
verifies the id_token, enforces `OIDC_ALLOWED_GROUPS`, and funnels into `completeLogin`. `state`/`nonce`
are compared in constant time (OAuth 2.0 Security BCP / RFC 9700).

### Social (Google, GitHub, Facebook, Apple, Microsoft, Discord + any OIDC)
`GET /auth/social/{provider}/login`. **Google**, **Apple** & **Microsoft/Entra** use OIDC
(verified-email id_token + nonce + `azp`); **GitHub** uses REST (`/user` + `/user/emails`,
primary+verified); **Facebook** uses the Graph API (`/me`, with an `appsecret_proof`); **Discord**
uses REST (`/users/@me`, verified email). Identities key on **(provider, subject)**; a new identity
links to a **verified-email** user, takes over an unverified account a provisioning source made,
**reclaims** an unverified squatter, or creates one (see
[account-linking invariant](#account-linking-invariant)). A login started at one provider finishes
only at that provider's callback.

**Any OIDC provider** — register one programmatically and it mounts at `/auth/social/<name>/…`:

```go
cfg.SocialOIDC = []authx.SocialOIDCProvider{{
    Name: "gitlab", Issuer: "https://gitlab.com",
    ClientID: id, ClientSecret: secret, // Scopes default to openid, email, profile
}}
```

This covers GitLab, Okta, Auth0, Keycloak, and the like with the same PKCE + nonce + `azp` +
`email_verified` path as Google. Set `AssumeVerified` per provider to control whether a token that omits
`email_verified` is trusted (only for a single, trusted issuer that owns its addresses); an explicit
`email_verified: false` is always refused, and a missing `email` is never filled from
`preferred_username` (only the pinned-tenant Microsoft preset does that). `GET /auth/config`
lists every enabled provider in `socialProviders` so the SPA can render the right buttons.

> **Microsoft / Entra — pin your tenant.** The multi-tenant endpoints (`common`, `organizations`,
> `consumers` — by name or by its tenant id — or an unset `MICROSOFT_TENANT`) accept id_tokens from
> *any* Entra tenant, so the token's email is attacker-controllable (the
> [nOAuth](https://www.descope.com/blog/post/noauth) class). go-auth-x therefore does **not** trust
> the email in multi-tenant mode — because Entra omits `email_verified`, those sign-ins are refused.
> Set `MICROSOFT_TENANT` to a single tenant GUID or a verified custom domain to enable Microsoft
> sign-in; only then is the tenant-owned email trusted for account linking.

**Sign in with Apple** needs four env values (`APPLE_CLIENT_ID` = Services ID, `APPLE_TEAM_ID`,
`APPLE_KEY_ID`, `APPLE_PRIVATE_KEY` = the `.p8` PEM) — the library signs Apple's ES256 client-secret JWT
for you and regenerates it per exchange. Because Apple returns its callback via **`form_post`** (a
cross-site POST), the login flow cookie is set `SameSite=None`, so **Apple requires HTTPS** and the name
is delivered only on the user's first authorization.

### Two-factor (TOTP + recovery codes)
Wire the optional `TwoFactorStore` with `SetTwoFactorStore(store)` (reference impls in `gormstore` +
`memory`). TOTP is implemented with the **standard library only — no dependency** (RFC 4226/6238,
HMAC-SHA1 / 6 digits / 30s, ±1-step skew), verified against the published RFC vectors.

- **Enroll** — `POST /auth/2fa/totp/begin` (session-gated; a user who already has a password or TOTP
  must step up first — `403 reauth_required` — so a stolen session can't add a factor of its own;
  passkey registration and a first password follow the same rule) returns the `otpauth://` URI + base32 secret
  (**you render the QR** — the library ships no image dependency); `POST /auth/2fa/totp/confirm`
  validates a code, enables it, and returns single-use **recovery codes** once.
- **Enforce** — when a user has TOTP enabled, a first-factor login no longer mints the session: it sets
  a short-lived signed **`2fa_pending`** cookie and the response signals a second factor is needed
  (`{ "twoFactorRequired": true }` for the JSON methods; a redirect with `?mfa=required` for
  social/magic-link — poll `GET /auth/2fa/pending`). `POST /auth/2fa/verify` with a TOTP **or** a
  recovery code finishes the login.
- **Security** — codes are constant-time compared; a used time-step is remembered to reject **replay**;
  recovery codes are **sha256-at-rest + single-use**; `POST /auth/2fa/disable` requires a current code;
  `/auth/2fa/verify` is rate-limited, and a code checked by `/auth/reauth` draws on the same budget. A
  store error never reads as "no second factor": the sign-in fails instead.
- **Passkey as a second factor** — a 2FA-halted login can instead complete the second step with a
  registered passkey (`POST /auth/2fa/webauthn/begin` + `/finish`).
- **Step-up / re-auth** — wrap sensitive routes with `authn.RequireStepUpHTTP(maxAge)`; a stale/absent
  step-up returns `403 {"error":"reauth_required"}`, and `POST /auth/reauth` (password **or** a 2FA
  code) or `POST /auth/reauth/webauthn/begin` + `/finish` (a passkey, user verification required)
  sets a short-lived step-up cookie so the action can proceed. `GET /auth/config` lists the methods
  on offer (`reauth`). The library's own account changes accept a password or code step-up only: a
  user with TOTP adds a sign-in method (a passkey, a first password) only after stepping up **with a
  code**, since the password alone re-proves nothing a stolen password hasn't. A user whose only
  sign-in method is passkeys makes those changes on their session alone, unless
  `PASSKEY_ACCOUNT_STEPUP` is on: then they step up with a passkey first.

---

## HTTP endpoints

Mounted under `/auth` by `Handler()`:

| Method | Path | Purpose | Auth |
|---|---|---|---|
| GET | `/auth/login` · `/auth/callback` | OIDC start / callback | public |
| GET | `/auth/me` · `/auth/config` | session info / enabled methods, social providers and the CSRF cookie's name | public |
| POST · GET | `/auth/logout` | sign out (`POST` with the CSRF token; `GET` unless `LOGOUT_POST_ONLY`) | session |
| POST | `/auth/password/signup` · `/auth/password/login` | password signup / login | public |
| POST | `/auth/password/reset/request` · `/auth/password/reset/confirm` | password reset | public |
| POST | `/auth/email/request` | request a magic-link | public |
| GET | `/auth/email/login` · `/auth/email/verify` | redeem magic-link / verify email | token |
| POST | `/auth/email-otp/send` · `/auth/email-otp/verify` | request / redeem a sign-in code (6 digits; 8 under guessing) | public |
| GET | `/auth/email/change` | confirm a new email (change-email flow) | token + the account's session |
| POST | `/auth/webauthn/login/begin` · `/auth/webauthn/login/finish` | passkey sign-in (discoverable / QR) | public |
| POST | `/auth/webauthn/register/begin` · `/auth/webauthn/register/finish` | enroll a passkey | session |
| GET | `/auth/social/{provider}/login` | start social login (Google / GitHub / Facebook / Apple / Microsoft / Discord / any OIDC) | public |
| GET · POST | `/auth/social/{provider}/callback` | social callback (POST is Apple's `form_post`) | public |
| POST | `/auth/2fa/totp/begin` · `/auth/2fa/totp/confirm` · `/auth/2fa/disable` | enroll / confirm / disable TOTP | session |
| POST · GET | `/auth/2fa/verify` · `/auth/2fa/pending` | finish a 2FA-challenged login / poll state | 2fa-pending cookie |
| POST | `/auth/2fa/webauthn/begin` · `/auth/2fa/webauthn/finish` | passkey as the second factor | 2fa-pending cookie |
| POST | `/auth/reauth` | step-up re-auth (password or a 2FA code) | session + CSRF |
| POST | `/auth/reauth/webauthn/begin` · `/auth/reauth/webauthn/finish` | step-up re-auth with a passkey | session + CSRF |
| GET | `/auth/api/account` | account + passkeys + linked providers | session |
| POST | `/auth/api/account/password` | set/change password | session + CSRF |
| POST | `/auth/api/account/email` | start a verified email change | session + step-up + CSRF |
| DELETE | `/auth/api/account` | delete the account (irreversible) | session + step-up + CSRF |
| POST · DELETE | `/auth/api/passkeys/{id}` | rename / remove a passkey | session + CSRF |
| DELETE | `/auth/api/identities/{provider}` | unlink a social/OIDC identity | session + CSRF |
| POST | `/auth/api/identities/{provider}/connect` | ask to (re)connect a provider, then follow `next` to its login | session + CSRF |
| GET · DELETE | `/auth/api/sessions` · `/auth/api/sessions/{sid}` | list / revoke your sessions | session (+ CSRF) |
| POST | `/auth/api/sessions/revoke-others` | sign out your other devices | session + CSRF |
| POST | `/auth/api/stop-impersonating` | end an admin impersonation session | session + CSRF |
| GET | `/auth/orgs` | my org memberships + the active org | session |
| POST | `/auth/org/switch` | switch (or clear) the active org | session + CSRF |
| GET | `/auth/org/members` | list the active org's members | session (member) |
| POST · DELETE | `/auth/org/members/{userId}` | set a member's role / remove (or leave) | session (owner/admin) + CSRF |
| POST · GET | `/auth/org/invites` | email a single-use org invite / list pending | session (owner/admin) (+ CSRF) |
| DELETE | `/auth/org/invites/{id}` | revoke a pending invite | session (owner/admin) + CSRF |
| GET | `/auth/org/invite/accept` | redeem an invite from the emailed link | session + token |

The account, session-management, unlink, and delete endpoints require a **`SessionStore`** only for the
device-list/revoke features; everything else works statelessly. Step-up-gated actions expect a fresh
`POST /auth/reauth` (see [Two-factor](#two-factor-totp--recovery-codes)).

- **Changing email** — the confirmation link is opened in a browser signed in to the account (signed
  out, it sends the user to sign in and back). A password reset or change, or signing out the other
  sessions, cancels a change that is pending.
- **Disconnecting a provider** — it stays disconnected: it no longer signs in to the account by
  email until the user reconnects it with `POST /auth/api/identities/{provider}/connect`.
- **Impersonation** — an operator's impersonation session can read, switch the active org and end
  itself; every other state-changing `/auth` endpoint answers `403`.
- **Without a `SessionStore`** sessions are stateless. Disabling, banning or deleting a user, and a
  new password (set, changed or reset), still end them: the account is read on every request. But
  **signing out does not end a copy of the cookie** — it works until it expires (12 h, or 30 d with
  remember-me) — and users can't list or sign out devices. A warning says so at start-up. Wire one
  for anything that needs revocation.

**The gate's fixed paths.** `GateHTTP` always lets through `/auth/*`, `/_next/*`, `/api/health` and
`/favicon.ico`, whatever `Config.PublicPath` says — don't serve anything private under them. With no
`PublicPath`, `/signup`, `/welcome`, `/restore`, `/login`, `/register`, `/recover`, `/reset` and
`/verify` are public too. An unauthenticated request gets `401` JSON under `/api` and `/ws`, and a
redirect to `/welcome?next=…` elsewhere; the emails link to `/login`.

---

## Directory layer

Optional. Wire `SetDirectoryStore(store)` to enable groups, access control, API keys, the admin REST
API, and the LDAP/SCIM integrations.

### Groups & access control
Groups are first-class and **surfaced in the session at login**; `RequireGroupsHTTP` re-reads directory
groups live, so a removal takes effect at once. Gate routes by group membership — for sessions *and*
API keys carrying the `app` scope:

```go
// gate by group membership — works for both session users and API keys (scope "app"):
mux.Handle("/reports", authn.RequireGroupsHTTP("analysts", "admins")(reportsHandler))
```

### API keys
`axk_`-prefixed, **sha256-at-rest**, with optional expiry, groups, and **scopes**. Scopes are
**deny-by-default** (least privilege): an empty list grants **nothing**. The library reads four:

| Scope | Opens |
|---|---|
| `admin` | the admin API (`/auth/admin/*`) |
| `scim` | a SCIM mount you gate with `ValidateAPIKeyScope(t, "scim")` |
| `app` (`authx.ScopeApp`) | your own routes behind `GateHTTP` / `RequireGroupsHTTP` — where the key's groups then count |
| `*` | all of them (a root key) |

Gate a surface of your own with `authn.ValidateAPIKeyScope(raw, "<scope>")`. The bare
`authn.ValidateAPIKey(raw)` checks no scope (it does refuse org-bound keys) — don't gate with it.
CSRF is skipped for a Bearer request that carries no session cookie. The raw key is shown **once** at
creation.

- A key **mints** only scopes it has itself, and no key that outlives it; the owner's session mints
  anything.
- A key **can't act on the owner's account** (disable, ban, delete, set its password, impersonate
  it): that takes an owner session.

### Admin REST API (`/auth/admin`)
Gated by an **owner session** (`OWNER_EMAIL`) **or** a valid API key carrying the `admin` scope. Every
state-changing call leaves an audit row naming who made it (the owner's subject, or `apikey:<id>`):

| Method | Path | Purpose |
|---|---|---|
| GET / POST | `/auth/admin/groups` | list / create groups |
| DELETE | `/auth/admin/groups/{id}` | delete a group |
| GET | `/auth/admin/groups/{id}/members` | list members |
| POST / DELETE | `/auth/admin/groups/{id}/members/{userId}` | add / remove a member |
| GET / POST | `/auth/admin/users` | list / create users |
| POST | `/auth/admin/users/{id}/disabled` | disable / enable a user |
| POST | `/auth/admin/users/{id}/ban` | set / clear a time-boxed ban (reason + optional expiry) |
| POST | `/auth/admin/users/{id}/password` | set / reset a user's password (policy-checked) |
| DELETE | `/auth/admin/users/{id}` | hard-delete a user (cascade) |
| POST | `/auth/admin/users/{id}/impersonate` | start impersonating a user |
| GET / POST | `/auth/admin/users/{id}/sessions` · `…/sessions/revoke` | list / revoke a user's sessions |
| GET / POST | `/auth/admin/apikeys` | list / create keys (create returns the raw key once) |
| DELETE | `/auth/admin/apikeys/{id}` | revoke a key |
| GET / POST | `/auth/admin/orgs` | list / create organizations |
| POST / DELETE | `/auth/admin/orgs/{id}` | rename / delete an organization |
| GET | `/auth/admin/orgs/{id}/members` | list an org's members |
| POST / DELETE | `/auth/admin/orgs/{id}/members/{userId}` | set a member's role / remove (the recovery path past the last-owner guard) |
| GET / POST | `/auth/admin/orgs/{id}/groups` | list / create an org's groups |
| DELETE | `/auth/admin/orgs/{id}/groups/{groupId}` | delete an org's group |
| GET | `/auth/admin/orgs/{id}/groups/{groupId}/members` | list its members |
| POST / DELETE | `/auth/admin/orgs/{id}/groups/{groupId}/members/{userId}` | add / remove a member (org members only) |

`disabled` and `ban` take their flag in the body (`{"disabled": true}`, `{"banned": true}`) and refuse a
request without it. An operator's password reset and session revoke end the user's sessions, OAuth
grants and any pending change of email. A password set when *creating* an unverified user is
dropped when the user first verifies their address — create them with `emailVerified: true`, or
set the password afterwards.

### LDAP sync
One-way scheduled pull of users + groups + membership from LDAP/Active Directory:

```go
syncer := ldapsync.New(ldapsync.Config{
	URL: "ldaps://ldap.example.com", BindDN: "...", BindPassword: "...",
	UserBaseDN: "ou=people,dc=example,dc=com", GroupBaseDN: "ou=groups,dc=example,dc=com",
	// AD: AttrUID:"sAMAccountName", GroupFilter:"(objectClass=group)", AttrGroupMember:"member"
}, store)
result, err := syncer.Sync() // run on a schedule
```

An entry whose `mail` already belongs to an account the sync didn't create (a local or social sign-in,
the owner) is skipped and reported in `result.Errors` — set `AdoptExisting: true` only for a directory
you trust as much as your own sign-in. Deprovisioning (`DeprovisionMissing`) ends the user's sessions;
`MaxDeprovision` caps how many one run may disable (a search that came back partial disables none).

Group memberships follow the directory: a synced user removed from an LDAP group, or whose group left
LDAP, loses the membership on the next sync (`KeepStaleMemberships` turns that off; members that
aren't LDAP users are never touched). An LDAP group adopts an existing group of the same name unless
`OwnGroupsOnly` is set. Key users on an attribute entries can't set themselves (`entryUUID`,
`objectGUID`): a `uid` found on more than one entry is synced from none.
An entry whose `mail` changed moves its account to the new address signed out and without its sign-in
methods (as SCIM does): the new mailbox's holder proves it, or signs in through the IdP.

### SCIM 2.0
A mountable provisioning server so an upstream IdP (Okta, Entra/Azure AD, JumpCloud) can push and
deprovision Users + Groups. Supports create / read / list / **PATCH deprovision (`active=false`)** /
**PUT replace** / delete, a **`/Bulk`** endpoint, **filters** (`eq`/`ne`/`co`/`sw`/`ew`/`gt`/`ge`/`lt`/`le`/`pr`
with **`and`/`or`/`not`** + parens + **valuePath** `emails[type eq "work"]`), **sorting**
(`sortBy`/`sortOrder`), **pagination** (`startIndex`/`count`), and **ETags** (`If-Match` / `If-None-Match`).
Resources carry `meta.created`/`meta.lastModified`, and discovery is complete: `ServiceProviderConfig` /
`ResourceTypes` / full **`/Schemas`** documents (+ `/Schemas/{id}`). Bearer-auth with
`ValidateAPIKeyScope(t, "scim")` — never the bare `ValidateAPIKey`, which checks no scope.
**What the `scim` scope can do on the global mount:** create users; update, activate and deactivate
the accounts **it provisioned** (others — a local or social sign-in, the owner — answer
`400 mutability`, and a replace that omits `active` changes nobody's state); and manage **every**
group and its membership, including groups your app created — treat a `scim` key as a group
administrator. A deactivation or member removal the store fails to make answers 5xx, never 200.
SCIM may re-point the email only of accounts it provisioned; other accounts keep theirs, and
a replace never verifies an address. An account SCIM moves to another address is signed out and loses
its sign-in methods (password, passkeys, linked providers, TOTP): it belongs to whoever holds the new
mailbox, who signs in through the IdP or proves it by link, code or reset.
Group membership changes are written in **one batch** when the store implements `BatchGroupStore`
(both reference stores do), and `srv.SetLogger(l)` routes internal errors to your `*slog.Logger`.

```go
mux.Handle("/scim/v2/", http.StripPrefix("/scim/v2",
	scim.NewServer(store, func(t string) bool { return authn.ValidateAPIKeyScope(t, "scim") }).Handler()))
```

### Organizations (multi-tenant orgs)

Optional, via its own store: `SetOrgStore(store)` (both reference stores implement it; also requires
a `CredentialStore` — memberships are keyed by its user IDs). Orgs are a layer **above**
authentication: users stay global (one account, many orgs, a different role in each — reserved
`owner`/`admin`/`member` plus your own tokens), so the one-user-per-email invariant and the safe
account-linking rule are untouched. If you need fully **isolated user pools** instead (realm-style
tenancy), run one `Authenticator` + store per tenant and route by host — that composes today and
needs no schema.

- **Active org in the session** — a sole membership is auto-activated at login; with several, the app
  shows a picker and calls `POST /auth/org/switch` (live membership check, cookie re-minted with its
  remaining lifetime — `/auth/me` returns `org`, `orgRole`, and the full `orgs` list).
- **Enforcement is live** — `RequireOrgHTTP(roles...)` re-verifies membership + role against the store
  on every request, so off-boarding takes effect immediately, not at cookie expiry. It gates *who is
  acting in which org*; row-level isolation of your app's data remains your responsibility.
- **Invites** — `POST /auth/org/invites` emails a single-use, hashed-at-rest token whose org + role
  bind to a **first-class record**: pending invites are listable (`GET`) and revocable
  (`DELETE /{id}`), and re-inviting an address replaces its pending invite. Accepting requires
  signing in with the invited address (the token proves the mailbox — so it also marks the email
  verified); nothing in the link can be tampered with, and the wrong account can't burn the token.
  Owners/admins invite; only owners may grant `owner`.
- **Member management** — members list the org; owners/admins set roles and remove members; anyone
  may leave. **Admins grant `admin` and `member`; any other role — your app's own, like the
  `billing` below — takes an owner** (`Config.OrgAdminMayGrant` lets admins grant some). A serialized
  **last-owner guard** refuses demoting/removing the final owner, and the sole owner deleting their
  account (the admin API bypasses it as the recovery path).
- **Org-scoped groups & API keys** (via the `OrgDirectoryStore` upgrade interface — both reference
  stores implement it) — groups and keys bound to one org, invisible to every global surface: two
  orgs both own "engineering" (never in the session cookie; gate with **`RequireOrgGroupsHTTP`**,
  checked live), and an org-bound key is refused by `adminGuard`/`ValidateAPIKeyScope` outright,
  passing only `ValidateOrgAPIKeyScope` for its own org.
- **Per-customer SCIM** — `NewOrgScopedDirectory(store, store, org.ID)` presents ONE org as a
  complete `DirectoryStore` for `scim.NewServer`, so each customer's IdP provisions only its own
  org: subjects are namespaced per org, an existing outside account is never adopted by an asserted
  email (409 — use the invite flow), and deprovisioning removes the user from the org, never the
  global account (owners can't be deprovisioned via SCIM at all).

```go
// per-customer SCIM mount: org-bound key + org-scoped directory view
view, _ := authx.NewOrgScopedDirectory(store, store, org.ID)
mux.Handle("/scim/"+org.Slug+"/v2/", http.StripPrefix("/scim/"+org.Slug+"/v2",
	scim.NewServer(view, func(t string) bool { return authn.ValidateOrgAPIKeyScope(t, "scim", org.ID) }).Handler()))
```

```go
authn.SetOrgStore(store) // gormstore + memory both implement authx.OrgStore

// gate an org-scoped area to live members (any role), or specific roles:
mux.Handle("/app/", authn.GateHTTP(authn.RequireOrgHTTP()(appHandler)))
mux.Handle("/app/billing", authn.GateHTTP(authn.RequireOrgHTTP(authx.OrgRoleOwner, "billing")(billingHandler)))
```

---

## OAuth 2.1 / OIDC provider

The optional `oidcprovider` package makes the app an authorization server. Other programs can then
ask a signed-in user for access: a satellite service, or an AI assistant's connector following the
[MCP authorization spec](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization).
It is built on [`zitadel/oidc`](https://github.com/zitadel/oidc), and the user signs in with the
go-auth-x session.

```go
p, err := oidcprovider.New(ctx, oidcprovider.Config{
    Issuer:        "https://app.example.com",
    Auth:          authn,
    Store:         store,                       // gormstore / memory implement authx.OAuthStore
    CryptoKey:     key32,                       // encrypts access tokens + seals signing keys
    Scopes:        []string{"notes:read"},
    DefaultScopes: []string{"notes:read"},
    Resources:     []string{"https://app.example.com/mcp"},
    ConsentURL:    func(id string) string { return "/connect?request=" + id },
    Registration:  true,                        // RFC 7591, for MCP clients
    ClientMetadataDocuments: true,              // https URL client_ids (MCP 2025-11-25)
    // KeyRotation: 90 * 24 * time.Hour,        // default; negative = never
    // KeyGrace:    24 * time.Hour,             // default; retired keys stay published this long
})
for _, pat := range p.Patterns() { mux.Handle(pat, p.Handler()) }

// The app's consent screen:
req, _ := p.Pending(ctx, id, session.Subject)   // client, scopes, resources
next, _ := p.Approve(ctx, id, session.Subject, oidcprovider.Decision{Scopes: chosen, Ref: myRecordID}) // refresh tokens only if chosen includes offline_access
// …then send the browser to next.

// The resource server:
g, err := p.VerifyFor(ctx, bearer, "https://app.example.com/mcp") // g.Subject, g.Scopes, g.Ref
```

- **Endpoints:** `{Prefix}/authorize`, `/token`, `/revoke`, `/introspect`, `/userinfo`, `/keys`,
  `/register`; the default `Prefix` is `/oauth`.
- **Metadata:** `/.well-known/oauth-authorization-server` (RFC 8414) and
  `/.well-known/openid-configuration`.
- **Public clients** must use PKCE with S256.
- **Access tokens** are opaque and bound to their resource. One stops working at once when its grant
  is revoked or its user is disabled, banned or deleted — at `Verify`, `/userinfo` and
  `/introspect` alike.
- **Codes** are single-use across replicas (a grant's ID is derived from its code, so the store
  refuses a second exchange); a code presented twice ends the grant it made (RFC 6749 §4.1.2).
  A request yields one code, issued at `{Prefix}/authorize/callback` only in a session of the user
  who signed in for it — knowing a request's id is not enough, so send the user's browser there.
- **One browser per request:** only the browser that opened `/authorize` (a cookie marks it) can go on
  with the request, so nobody can start one and have a signed-in user approve it from a link. A user
  who finishes elsewhere — say, signs in by an emailed link that opens in another browser — starts
  again from the application, unless `AllowOtherBrowser` is set.
- **Refresh tokens** rotate and are single-use. Replaying one ends the whole grant. A refresh asking
  for fewer scopes narrows that access token only.
- **Revoking:** `RevokeRef` ends every grant tied to the app's record, `RevokeUser` every grant of a
  user. Deleting an account removes the user's OAuth records (both reference stores), and the
  clean-up drops grants left without any token.
- **Fresh sign-in:** `prompt=login` and `max_age` are honored. A session signed in too long ago is
  sent to `ReauthURL` (default `LoginURL`) to sign in again; a page that sends a signed-in user
  straight back fails the request with `login_required`. ID tokens carry the real sign-in time as
  `auth_time` (the session's new `auth_time` claim, kept across re-mints such as an org switch).
- **Registration** is limited per address (IPv6 by /64). A dynamic client that is never used is
  removed after `UnusedClientTTL`, and at most `MaxUnusedClients` (default 10,000) are kept: past
  that the ones over an hour old go first, then registration answers `503`.
- **No consent screen** (`ConsentURL` nil) approves only clients the app registered itself
  (`RegisterClient`); a self-registered client is refused, and `New` refuses a nil `ConsentURL`
  together with `Registration` or `ClientMetadataDocuments`.
- **Client ID Metadata Documents** (`ClientMetadataDocuments`): a client may use an https URL as its
  `client_id`; the provider fetches its metadata there (the document's `client_id` must equal the
  URL; public clients only, PKCE required). Documents are cached in memory (`Cache-Control` max-age,
  5 min – 24 h, default 1 h), never stored. The fetch only reaches public addresses, is pinned to
  the address it checked (no DNS rebinding), follows no redirect, and is limited to 5 s and 64 KB.
  Fetches the cache can't answer are limited per address, and concurrent lookups share one fetch.
- **Signing keys** rotate: after `KeyRotation` (default 90 days) a new key signs and the old one
  stays in the JWKS for `KeyGrace` (default 24 h), then is deleted. Replicas re-read the keys
  every five minutes. `RotateKeys` forces a rotation; **after a leak use `ReplaceKeys`**, which drops
  the old keys at once (a retired key still verifies what is signed with it). Keys are sealed at
  rest (AES-GCM, under a key derived from `CryptoKey`), so a copy of the database alone can't sign
  tokens, and a key written to it unsealed is ignored (`AcceptPlaintextKeys` for the first start
  after upgrading from before v0.11); changing `CryptoKey` replaces them.
- **Bounds:** an authorization request's parameters are capped (`state` 2048 bytes, …), requests are
  limited per address, and unfinished ones are removed within minutes of expiring. A failed client
  lookup is a bare `invalid_client`.
- **Impersonation:** the login step, the built-in consent endpoint and the callback refuse an
  operator's impersonation session. An app that calls `Approve` itself must do the same
  (`SessionClaims.ImpersonatedBy != ""`).
- **Consent screen:** show the client's self-chosen name as a claim, together with `RedirectHost`,
  which is where the browser really goes back to. For a metadata-document client, `Client.ID` is
  its URL.

---

## Storage

go-auth-x ships two reference stores; both implement `CredentialStore` **and** `DirectoryStore` (plus
the optional `TwoFactorStore`, `SessionStore`, `OrgStore`, `OAuthStore`, and the `OrgDirectoryStore` /
`BatchGroupStore` / `SignupStore` / `TokenRevoker` / `FailureCounter` / `OAuthUnusedClients` upgrades):

- **`gormstore`** — Postgres/SQLite via GORM. `New(db)` migrates self-contained `authx_*` tables
  (so it won't collide with yours) and adds a unique-email index. Ships the **safe verified-email
  linking rule** and a reference `Authorizer`. `New(db, gormstore.WithTOTPKey(key))` encrypts the
  users' TOTP secrets, those already stored included, with a key of at least 32 random bytes kept
  outside the database (**recommended**; without it they are stored as they are). Give it to every
  replica at once, and keep it: without the key `New` fails. `WithTOTPKey(new, old)` changes it.
  Expired tokens and email codes are removed as new ones are written; the audit log and expired
  sessions are kept, for you to prune (`authx_login_audit`, `authx_sessions`).
- **`memory`** — zero-dependency, in-process. Great for tests, demos, and single-process apps; state
  is lost on restart and not shared across replicas.

**Bring your own:** implement `CredentialStore` (and optionally `DirectoryStore`) over your database.
The interfaces are deliberately small and return storage-agnostic DTOs, so `authx` never imports your
ORM. Compile-time conformance: `var _ authx.CredentialStore = (*MyStore)(nil)`. The security
properties rest on a few contracts the interfaces' doc comments spell out; the reference stores and
their tests show each one:

- Key emails with **`authx.NormalizeEmail`** (trimmed, lower-cased, without folding a non-ASCII
  letter into an ASCII one), and keep one user per email.
- **Single-use tokens** are consumed atomically, expiry checked in the store.
- `SetUserDisabled(true)` / `SetUserBan(true)` and `DeleteUser` **end the user's sessions** when the
  store is also the `SessionStore`; `UpsertExternalUser` moving an account to another email removes
  what signs in to it; `AddUserToGroup` leaves no membership behind for an id that names no user
  or group (the next account created with that id would inherit it).
- **`SignupStore`** makes the signup password write and the mailbox proof atomic across replicas
  (without it the `Authenticator` serializes them within one process); **`TokenRevoker`** lets a
  password reset cancel a pending email change; **`FailureCounter`** bounds guessing at six-digit
  codes over a day (without it only the short rate limits do).

**Entity IDs are opaque `string`s.** `AuthUser.ID`, `Group.ID`, `APIKeyInfo.ID`, and every id
parameter are opaque — `authx` never parses one or does arithmetic on it, it only hands it back to
you — so a store keyed by **uuid / ULID / KSUID** returns its native IDs verbatim. The reference GORM
store keeps `uint` primary keys and converts to/from decimal strings at its boundary (no DB
migration). Treat an unknown/unparseable id as a normal miss (`ErrNoUser` / `ErrNoGroup` / a no-op
delete); `""` is the reserved "no user" sentinel.

---

## Security model

- **Sessions** — HS256-signed cookie; **alg-confusion pinned** (rejects `alg:none`/non-HMAC); `exp`/`iat`
  enforced; rotated on every login. Remember-me extends the TTL (12 h → 30 d).
- **CSRF** — double-submit token (`X-CSRF-Token` ↔ `sweep_csrf` cookie), constant-time compare, enforced
  on non-GET `/api` + `/auth`; ensured per-session in the gate; skipped for Bearer (API-key) requests
  that carry no session cookie. With `COOKIE_HOST_PREFIX` the cookies are `__Host-`-prefixed, which a
  sibling subdomain can't plant.
- **Passwords** — bcrypt cost 12; NIST-style policy; constant-cost dummy-hash anti-enumeration; rehash tag.
- **Tokens** (magic-link / verify / reset) — 256-bit `crypto/rand`, sha256-at-rest, single-use (atomic),
  per-purpose TTL, always-200 anti-enumeration, bound to the account they were issued for.
- **Passkeys** — `rpID`/origin taken from the configured app origin (override with `WEBAUTHN_RPID`),
  **not** the request `Host` (so it can't be spoofed); signed ceremony cookie with a **single-use
  challenge**; **clone detection**.
- **Factors** — adding a sign-in method takes a fresh step-up, with a code when the user has TOTP;
  the user is told by email when one is added or removed; impersonation sessions can't change the
  account; API keys are scoped (`admin`, `scim`, `app`, `*`), grant no scope or group they lack, and
  can't create or act on the owner's account.
- **OAuth/OIDC** — Authorization Code + **PKCE (S256)** + `state` + `nonce`, constant-time compares;
  email trusted only when `email_verified` is set (or `OIDC_ASSUME_VERIFIED` for a single trusted IdP).
- **Rate limiting** — sliding-window per-IP + soft per-account lockout (durable counts; recovery paths
  stay open; a higher threshold for the owner). The windows are in memory per process: supply a
  shared-store backend via `SetRateLimiters` for multi-replica deployments.
- **Trusted proxies** — a built-in `X-Forwarded-For` walk trusting only `TrustedProxies()` ranges.
  The default trusts every private-range peer; where clients can reach the app from one without
  passing your proxy, set `TRUSTED_PROXIES` to the proxy itself, or they choose their own IP (and
  per-IP limit, and audit-log address).
- **Six-digit codes** — besides the rate limits, wrong ones are counted per account over a day, in the
  store: after 10 the user is emailed, after 30 an authenticator code is no longer accepted (a
  recovery code or a passkey still is) and emailed sign-in codes get two digits longer.
- **Fails closed** — a store error during sign-in ends the sign-in; it is never read as "no such
  user" or "no second factor". One exception, on purpose: a session that can't be checked goes on,
  so a brief outage doesn't sign everyone out (`SESSION_STRICT` refuses it). Taking an account back (a reset, a ban, a sign-out) answers 500, not
  success, when its sessions or OAuth grants could not all be ended.
- **Reporting a vulnerability** — see [SECURITY.md](./SECURITY.md).

### Account-linking invariant
The single most important rule, shipped in both reference stores and **covered by tests**: a credential
or social identity links to an existing user **only** on a **provider-verified or redemption-proven
email**. An unverified, non-bootstrap "squatter" row is **never adopted**. When a verified login
(OIDC/social/redeemed) lands on a squatter, it **reclaims** the email — deleting the squatter and its
credentials, then provisioning a clean verified user; an *unverified* collision is refused
(`ErrEmailConflict`). One kind of unverified account is kept instead of replaced: one a provisioning
source made (SCIM, an org's SCIM, LDAP) that its user hasn't signed in to yet. A social sign-in with
its verified address takes that account over — with its id and memberships, and with nothing that
signs in carried over — so the IdP that provisioned the person can still update and deprovision them.
This prevents the classic cross-provider account takeover (attacker pre-registers `victim@x`; the real
victim must never inherit the attacker's credentials).

---

## Framework support

**Pure `net/http`** — zero framework dependency (no Gin, no router). Use it anywhere:

- `Handler()` — mount `/auth/*` in any mux (net/http, chi, echo, …).
- `GateHTTP` / `CSRFHTTP` — middleware to gate + CSRF-protect your own routes.
- `RequireGroupsHTTP(...)` — per-group access control; `RequireOrgHTTP(...)` /
  `RequireOrgGroupsHTTP(...)` — per-org roles and groups; `RequireStepUpHTTP(maxAge)` — a fresh
  re-authentication.
- `SessionFromRequest(r)` / `GroupsFromRequest(r)` — read the authenticated principal.
- `ValidateAPIKeyScope` — Bearer API-key auth for a surface of your own, by scope (SCIM: `"scim"`).

The SCIM server is a standalone `http.Handler` too. Client IP is extracted with a built-in
trusted-proxy walk (`TrustedProxies()` / `TRUSTED_PROXIES`) — see [Security model](#security-model)
for what the default trusts.

---

## Testing

```bash
go test ./...                   # on the in-memory store
go test -tags gormstore ./...   # the same tests on gormstore (SQLite)
```

Covers every sign-in method end to end over HTTP, the **account-linking matrix**, the stores'
contracts (both reference stores; gormstore on SQLite), SCIM, LDAP sync against a fake directory, the
OAuth provider's flows, and the admin and org APIs. Every security fix has a regression test, named
for the behavior it pins, in the `security_*_test.go` files of the package it touches. The reference stores
carry compile-time interface assertions.

CI runs on every pull request and push to `main`: the tests under the race detector on the oldest Go
`go.mod` allows (1.27) and the current stable release, `go vet`, staticcheck, gofmt and a tidy
`go.mod`. The `security` workflow runs [govulncheck](https://go.dev/doc/security/vuln/) and an
[OWASP ZAP](https://www.zaproxy.org/) scan of `examples/demo` — a passive baseline on every change, a
full active scan weekly — with the rules in [`.zap/rules.tsv`](.zap/rules.tsv). A version tag is
vetted and tested again, checked with govulncheck, and published as a GitHub Release with its
CHANGELOG section. Actions are pinned to commits, and Dependabot keeps them and the Go modules
current.

---

## Project layout

```
go-auth-x/
├── *.go                  authx engine: session, password, webauthn, magic-link, oidc, social,
│                         csrf, ratelimit, middleware, http adapter, directory, admin
├── store/
│   ├── gormstore/        reference GORM CredentialStore + DirectoryStore (+ linking rule)
│   └── memory/           zero-dependency in-memory store
├── mailer/               SMTP (STARTTLS) Mailer
├── ldapsync/             LDAP/AD → directory sync
├── scim/                 SCIM 2.0 provisioning server
├── oidcprovider/         OAuth 2.1 / OIDC provider
├── examples/demo/        runnable demo (also the ZAP scan target)
├── .github/              CI, security scanning, release workflows; Dependabot
├── .zap/                 the ZAP scan's rules
├── CHANGELOG.md          every release's changes, behavior changes first
├── ROADMAP.md            what's shipped and what's next
├── SECURITY.md           how to report a vulnerability
├── LICENSE               MIT
└── README.md
```

---

## Roadmap

See **[ROADMAP.md](./ROADMAP.md)** for the full list and **[CHANGELOG.md](./CHANGELOG.md)** for details.

- **v0.20.0** (latest): **hardening** — without a `SessionStore`, sessions end with the account or a new
  password; guessing at six-digit codes is bounded over a day; `Config.StrictSessions` refuses sessions
  that can't be checked; self-registered OAuth clients and SCIM lists are limited. An emailed code can
  now have 8 digits (see the [CHANGELOG](./CHANGELOG.md)).
- **v0.19.0**: **security release** — fixes from a third review: SCIM deactivations from
  Microsoft Entra that were skipped; an `admin` API key becoming the owner; sign-outs that failed
  silently; organization access of disabled users without a `SessionStore`. Adds encrypted TOTP secrets
  (`gormstore.WithTOTPKey`) and emails when a user's sign-in changes. **Upgrade promptly**; several
  fixes change behavior (see the [CHANGELOG](./CHANGELOG.md)).
- **v0.18.1**: **Sign in with Apple gives the name** — Apple is asked for the user's
  name, and a sign-in that brings none (Apple sends it only the first time) keeps the stored one.
- **v0.18.0**: **access-ended hook** — `OnAccessEnded` tells the host when the library
  ends a user's access, with the reason; `gormstore`'s single-use checks are single statements and
  its OAuth clean-up works on MySQL; dependencies updated.
- **v0.17.0**: **passkey step-up for passkey-only accounts** — with `PASSKEY_ACCOUNT_STEPUP`,
  a user whose only sign-in method is passkeys steps up with one before adding a sign-in method,
  changing the email address or deleting the account. Opt-in; dependencies updated.
- **v0.16.0**: **step-up with a passkey** — `POST /auth/reauth/webauthn/begin` + `/finish`
  re-verify a signed-in user with a passkey; `RequireStepUpHTTP` accepts it. Purely additive: the
  library's own account changes keep taking a password or a code.
- **v0.15.0**: **Go 1.27 + dependencies** — Go 1.27 is the minimum; every dependency is on
  its latest version; the code uses Go 1.27's idioms. No behavior changes.
- **v0.14.0**: **security release** — fixes from a second review: OAuth codes handed to
  whoever knew a request's id; a `scim` key or an unproven signup becoming the owner; gormstore group
  removals that removed nobody; sign-in failing open on store errors; impersonation, step-up and
  API-key scope gaps; LDAP memberships that never ended. **Upgrade promptly**; several fixes change
  behavior — notably, API keys need the `app` scope for your gated routes (see the
  [CHANGELOG](./CHANGELOG.md)).
- **v0.13.0**: **security release** — fixes from a security audit: account takeover through
  signup squatting, SCIM email re-pointing, the OIDC callback and the 2FA endpoints; sessions that
  outlived password resets and deprovisioning; SCIM `/Bulk` memory exhaustion; credentialed CORS on
  the OAuth endpoints; and lower-severity races and throttles. **Upgrade promptly**; several fixes
  change behavior (see the [CHANGELOG](./CHANGELOG.md)).
- **v0.12.1**: **demo + security scanning** — `go run ./examples/demo` serves every surface
  against the in-memory store; CI runs govulncheck and an OWASP ZAP scan of the demo on every change
  (a full active scan weekly). No library code changed.
- **v0.12.0**: **fresh sign-ins + OAuth lifecycle** — the `oidcprovider` honors
  `prompt=login` and `max_age` (re-auth via `ReauthURL`; ID tokens carry the real sign-in time),
  deleting an account removes the user's OAuth records, grants left without tokens are cleaned up,
  auth-email logs are masked, dependencies are updated, and CI checks every pull request.
- **v0.11.0**: **`oidcprovider` hardening** — no silent approval of self-registered
  clients, codes single-use across replicas (a reused code ends its grant), access tokens that end
  with their grant and user, signing keys sealed at rest, throttled metadata-document fetches; and
  `/userinfo`, `/introspect` and access-token revocation fixed for go-auth-x subjects.
- **v0.10.1**: **`oidcprovider` fix** — a client whose metadata also lists grant types the
  provider doesn't offer (claude.ai's connectors list the JWT bearer grant) is accepted with those
  left out, instead of being refused at `/authorize`.
- **v0.10.0**: **OIDC provider key rotation + Client ID Metadata Documents** — the
  provider rotates its ID-token signing key (`KeyRotation`, default 90 days; retired keys stay
  published for `KeyGrace`; `RotateKeys` forces one), and an https URL can be a `client_id` (MCP
  2025-11-25), fetched with SSRF protection. Custom `OAuthStore`s add two key methods.
- **v0.9.0**: **embeddable OAuth 2.1 / OIDC provider** (`oidcprovider`, built on `zitadel/oidc`) —
  the go-auth-x session is the login, the consent screen is yours; dynamic registration, resource
  indicators, rotating refresh tokens, and a pluggable `OAuthStore`. Plus a **pluggable `slog`
  logger** (`Config.Logger` / `SetLogger`) and **batch group membership** (`BatchGroupStore`) for
  SCIM group syncs. Additive.
- **v0.8.0**: **opaque entity IDs** (issue #2) — every public entity ID is now an opaque
  `string` across the store interfaces, so uuid/ULID/KSUID-keyed stores pass their IDs straight
  through. **Breaking**, but no DB migration and no change for consumers of the reference stores (they
  keep `uint` PKs and convert at the boundary); custom store implementers update signatures to the
  `string` id types.
- **v0.7.0**: **organizations — org-scoped resources** — first-class listable/revocable invite
  records, per-org **groups** + **API keys** (via the optional `OrgDirectoryStore`), and **per-customer
  SCIM** (`NewOrgScopedDirectory`) with a namespaced, no-cross-tenant-rebind trust boundary.
- **v0.6.0**: **organizations — core** — an optional `OrgStore` (users stay global; per-org roles),
  an active-org session claim + `POST /auth/org/switch`, `RequireOrgHTTP` (live re-verification),
  email invites, self-service member management (last-owner guard), and admin org verbs. Additive.
- **v0.5.0**: **self-service, session management, admin, and hardening** — HIBP breach check,
  `SESSION_SECRET` rotation, email OTP, an optional `SessionStore` (server-side revocation / device
  list / sign-out-everywhere), self-service delete-account + verified change-email + OAuth unlink +
  passkey rename, and admin verbs (create / set-password / ban / hard-delete / impersonate). Plus two
  audit passes: Microsoft multi-tenant email no longer trusted (nOAuth), social-only deployments still
  gate, verify fails closed on a weak key, SCIM create-uniqueness, and more. **Breaking:** several new
  store-interface methods + the optional `SessionStore` (see CHANGELOG).
- **v0.4.1**: **`/auth/me` fix** — reports `authEnabled` and reads the session in local-only
  mode (local methods on, OIDC off), so frontends render the signed-in state and logout control.
- **v0.4.0**: a **security-hardening pass** from a full audit — fail-closed session signing,
  the account-linking invariant enforced on the OIDC callback, Apple `form_post` CSRF fix, 2FA/reauth
  throttling, an atomic TOTP replay guard, request body-size + SCIM filter-depth limits, plus LDAP
  paging, email/SMTP hardening, `Config.BrandName`, and bcrypt rehash-on-login. **Breaking:**
  `TwoFactorStore` gains `ClaimTOTPStep`.
- **v0.3.0**: **Microsoft/Entra + Discord + any-OIDC** social (`Config.SocialOIDC`); **SCIM**
  pagination (`startIndex`/`count`), `meta.created`/`lastModified`, and full `/Schemas` documents.
- **v0.2.0**: **2FA** (TOTP + recovery codes, passkey-as-2FA, step-up re-auth);
  **Apple + Facebook** social; a much richer **SCIM** server (full filter grammar + valuePath, sorting,
  strong ETags, Location/uniqueness/PATCH validation); and an **RFC-compliance hardening** pass.
- **v0.1.x**: pure **net/http**; OIDC, password, passkey (+ QR), magic-link, Google/GitHub social;
  GORM + in-memory stores; SMTP mailer; groups + per-group access control; API keys with
  **deny-by-default scopes** + admin REST API; LDAP sync; SCIM 2.0; the **squatter-reclaim** path.

---

## Contributing

Issues and PRs welcome — but report security issues privately, as [SECURITY.md](./SECURITY.md)
describes. You need Go 1.27 or later. Please run `go test -race ./...`, `go vet ./...` and `gofmt`
before submitting (CI also runs staticcheck), add a regression test for a fix, and an entry under
`[Unreleased]` in the CHANGELOG. Keep the boundaries intact: the `authx` package must stay
storage-agnostic (no specific ORM) and framework-free (net/http only — no web framework imports). New
auth methods should funnel through `completeLogin` and respect the account-linking invariant.

---

## License

[MIT](./LICENSE) © 2026 Alex Savin.
