package oidcprovider

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	authx "github.com/alex-savin/go-auth-x"
)

// registration is the RFC 7591 client metadata a client sends (and gets back).
type registration struct {
	RedirectURIs            []string `json:"redirect_uris"`
	ClientName              string   `json:"client_name,omitempty"`
	ClientURI               string   `json:"client_uri,omitempty"`
	LogoURI                 string   `json:"logo_uri,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	Scope                   string   `json:"scope,omitempty"`
}

// register is dynamic client registration (RFC 7591). Anyone may register — registering gives
// no access, only a user's approval does — so it is limited per address, and a client that never
// gets a token is removed after Config.UnusedClientTTL.
func (p *Provider) register(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !p.reg.allow(authx.RateLimitKey(p.cfg.Auth.ClientIP(r)), time.Now()) {
		writeErr(w, http.StatusTooManyRequests, "too_many_requests", "too many registrations; try again later")
		return
	}
	var m registration
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&m); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_client_metadata", "the body must be JSON client metadata")
		return
	}
	if len(m.RedirectURIs) == 0 || len(m.RedirectURIs) > 10 {
		writeErr(w, http.StatusBadRequest, "invalid_redirect_uri", "one to ten redirect_uris are required")
		return
	}
	for _, u := range m.RedirectURIs {
		if !p.redirectOK(u) {
			writeErr(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uris must be https, a loopback http address, or an app's own scheme")
			return
		}
	}
	if len(m.ResponseTypes) == 0 {
		m.ResponseTypes = []string{string(oidc.ResponseTypeCode)}
	}
	if !slices.Equal(m.ResponseTypes, []string{string(oidc.ResponseTypeCode)}) {
		writeErr(w, http.StatusBadRequest, "invalid_client_metadata", "only the code response type is supported")
		return
	}
	grants, ok := supportedGrants(m.GrantTypes)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_client_metadata", "grant_types must include authorization_code or refresh_token")
		return
	}
	m.GrantTypes = grants
	if m.TokenEndpointAuthMethod == "" {
		m.TokenEndpointAuthMethod = string(oidc.AuthMethodBasic) // RFC 7591's default
	}
	switch oidc.AuthMethod(m.TokenEndpointAuthMethod) {
	case oidc.AuthMethodNone, oidc.AuthMethodBasic, oidc.AuthMethodPost:
	default:
		writeErr(w, http.StatusBadRequest, "invalid_client_metadata", "token_endpoint_auth_method may be none, client_secret_basic or client_secret_post")
		return
	}
	m.ClientName = cleanName(m.ClientName)
	m.ClientURI = httpsOrEmpty(m.ClientURI)
	m.LogoURI = httpsOrEmpty(m.LogoURI)
	m.Scope = ""

	now := time.Now().UTC()
	if room, err := p.roomForClient(now); err != nil || !room {
		p.cfg.Logger.Error("oidcprovider: refusing client registrations: too many unused clients, or they could not be counted",
			"max", p.cfg.MaxUnusedClients, "err", err)
		writeErr(w, http.StatusServiceUnavailable, "temporarily_unavailable", "no more clients can be registered right now; try again later")
		return
	}
	c := &authx.OAuthClient{
		ID: "dyn_" + randomID(16), Name: m.ClientName, URI: m.ClientURI, LogoURI: m.LogoURI,
		RedirectURIs: m.RedirectURIs, GrantTypes: m.GrantTypes, AuthMethod: m.TokenEndpointAuthMethod, Dynamic: true, CreatedAt: now,
	}
	secret := ""
	if c.AuthMethod != string(oidc.AuthMethodNone) {
		secret = randomID(32)
		c.SecretHash = hash(secret)
	}
	if err := p.cfg.Store.CreateOAuthClient(c); err != nil {
		p.cfg.Logger.Error("oidcprovider: registering a client failed", "err", err)
		writeErr(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	out := map[string]any{
		"client_id":                  c.ID,
		"client_id_issued_at":        now.Unix(),
		"redirect_uris":              m.RedirectURIs,
		"grant_types":                m.GrantTypes,
		"response_types":             m.ResponseTypes,
		"token_endpoint_auth_method": m.TokenEndpointAuthMethod,
	}
	if secret != "" {
		out["client_secret"] = secret
		out["client_secret_expires_at"] = 0
	}
	for k, v := range map[string]string{"client_name": m.ClientName, "client_uri": m.ClientURI, "logo_uri": m.LogoURI} {
		if v != "" {
			out[k] = v
		}
	}
	writeJSON(w, http.StatusCreated, out)
}

// unusedClientGrace is how long a new client is safe from being removed to make room: enough to go
// from registering to its first token.
const unusedClientGrace = time.Hour

// roomForClient reports whether one more dynamic client may be registered, removing old unused ones
// when there are too many (Config.MaxUnusedClients).
func (p *Provider) roomForClient(now time.Time) (bool, error) {
	s, ok := p.cfg.Store.(authx.OAuthUnusedClients)
	if !ok || p.cfg.MaxUnusedClients < 0 {
		return true, nil
	}
	n, err := s.CountUnusedOAuthClients()
	if err != nil || n < p.cfg.MaxUnusedClients {
		return err == nil, err
	}
	if err := s.DeleteUnusedOAuthClients(now.Add(-unusedClientGrace)); err != nil {
		return false, err
	}
	n, err = s.CountUnusedOAuthClients()
	return err == nil && n < p.cfg.MaxUnusedClients, err
}

// RegisterClient adds a client the app knows (not dynamic). A confidential client gets a secret,
// returned once; a public one (AuthMethod "none") must use PKCE.
func (p *Provider) RegisterClient(c authx.OAuthClient) (secret string, err error) {
	if c.ID == "" {
		c.ID = randomID(16)
	}
	if c.AuthMethod == "" {
		c.AuthMethod = string(oidc.AuthMethodBasic)
	}
	if len(c.GrantTypes) == 0 {
		c.GrantTypes = []string{string(oidc.GrantTypeCode), string(oidc.GrantTypeRefreshToken)}
	}
	if c.AuthMethod != string(oidc.AuthMethodNone) {
		secret = randomID(32)
		c.SecretHash = hash(secret)
	}
	c.Dynamic = false
	c.CreatedAt = time.Now().UTC()
	return secret, p.cfg.Store.CreateOAuthClient(&c)
}

// supportedGrants keeps of a client's grant types those this provider issues tokens for (the
// code, and refresh tokens), the code always among them. Others it also names (a JWT bearer grant,
// say, which claude.ai's client metadata lists) are left out rather than refused: the client
// simply cannot use them here (RFC 7591 lets the server replace what was asked; the registration
// response says what it got). A client asking only for grants not supported is refused (ok false).
func supportedGrants(asked []string) (grants []string, ok bool) {
	code, refresh := slices.Contains(asked, string(oidc.GrantTypeCode)), slices.Contains(asked, string(oidc.GrantTypeRefreshToken))
	if len(asked) > 0 && !code && !refresh {
		return nil, false
	}
	grants = []string{string(oidc.GrantTypeCode)}
	if refresh {
		grants = append(grants, string(oidc.GrantTypeRefreshToken))
	}
	return grants, true
}

// redirectOK allows https, http to a loopback address (a native app's local listener), and a
// private-use scheme in reverse-domain form ("com.example.app:/cb", RFC 8252) — never javascript:,
// data: or the like, and no fragments.
func (p *Provider) redirectOK(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Fragment != "" || u.Scheme == "" {
		return false
	}
	switch u.Scheme {
	case "https":
		return u.Host != ""
	case "http":
		h := u.Hostname()
		return h == "localhost" || h == "127.0.0.1" || h == "::1"
	}
	return strings.Contains(u.Scheme, ".")
}

// httpsOrEmpty keeps a client's self-declared home page or logo only when it is a plain https URL.
// It ends up in the app's consent page, in an href or src: one carrying markup characters is dropped
// rather than trusted to be escaped there.
func httpsOrEmpty(raw string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || len(raw) > 500 || strings.ContainsAny(raw, "\"'<>`\\ \t\r\n") {
		return ""
	}
	return u.String()
}

// cleanName keeps a client's self-chosen name printable and short (it is shown to the user), and
// free of markup characters: the consent page should escape it, and gets nothing to escape.
func cleanName(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || strings.ContainsRune("<>\"`", r) {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if r := []rune(s); len(r) > 80 {
		s = string(r[:80])
	}
	return s
}

// discovery serves the metadata at /.well-known/openid-configuration and RFC 8414's
// /.well-known/oauth-authorization-server: zitadel's document, plus the registration endpoint,
// client metadata documents and public clients — and without what this provider doesn't do: the
// device, JWT-profile and private_key_jwt bits, and RP-initiated logout (TerminateSession ends
// nothing, and no post-logout redirect is registered, so the endpoint would only 404).
func (p *Provider) discovery(w http.ResponseWriter, r *http.Request) {
	rec := httptest.NewRecorder()
	r2 := r.Clone(r.Context())
	r2.URL.Path = "/.well-known/openid-configuration"
	p.op.ServeHTTP(rec, r2)
	var doc map[string]any
	if rec.Code != http.StatusOK || json.NewDecoder(bytes.NewReader(rec.Body.Bytes())).Decode(&doc) != nil {
		writeErr(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	if p.cfg.Registration {
		doc["registration_endpoint"] = p.cfg.Issuer + p.prefix + "/register"
	}
	if p.cfg.ClientMetadataDocuments {
		doc["client_id_metadata_document_supported"] = true
	}
	doc["code_challenge_methods_supported"] = []string{string(oidc.CodeChallengeMethodS256)}
	doc["response_types_supported"] = []string{string(oidc.ResponseTypeCode)}
	doc["grant_types_supported"] = []string{string(oidc.GrantTypeCode), string(oidc.GrantTypeRefreshToken)}
	doc["token_endpoint_auth_methods_supported"] = []string{string(oidc.AuthMethodNone), string(oidc.AuthMethodBasic), string(oidc.AuthMethodPost)}
	for _, k := range []string{
		"device_authorization_endpoint", "end_session_endpoint", "request_object_signing_alg_values_supported",
		"token_endpoint_auth_signing_alg_values_supported", "revocation_endpoint_auth_signing_alg_values_supported",
		"introspection_endpoint_auth_signing_alg_values_supported", "claims_supported",
	} {
		delete(doc, k)
	}
	for _, k := range []string{"revocation_endpoint_auth_methods_supported", "introspection_endpoint_auth_methods_supported"} {
		if _, ok := doc[k]; ok {
			doc[k] = doc["token_endpoint_auth_methods_supported"]
		}
	}
	w.Header().Set("Access-Control-Allow-Origin", "*") // browser-based clients read it cross-origin
	writeJSON(w, http.StatusOK, doc)
}
