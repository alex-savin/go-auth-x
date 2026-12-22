package oidcprovider

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"
)

// An authorization request is bound to the browser that started it. The browser holds a random value
// in a cookie, and the request's id ends in a MAC of the id's random part and that value: no state is
// kept for it, one cookie serves any number of requests at once, and who knows an id can't tell what
// cookie goes with it. The cookie identifies a browser, not a user, and grants nothing on its own.

const browserIDLen = 32 // randomID(24), encoded

// browserCookie is the cookie's name: "__Host-" over https, so that a sibling subdomain can't plant
// its own browser's value in a user's.
func (p *Provider) browserCookie() string {
	if p.cfg.Insecure {
		return "authx_oauth_browser"
	}
	return "__Host-authx_oauth_browser"
}

// browser returns the browser's value, giving it one first if it has none. The cookie is Lax: the
// client sends the user here from its own site.
func (p *Provider) browser(w http.ResponseWriter, r *http.Request) string {
	if v := p.browserOf(r); v != "" {
		return v
	}
	v := randomID(24)
	http.SetCookie(w, &http.Cookie{Name: p.browserCookie(), Value: v, // #nosec G124 -- Secure unless Config.Insecure (development)
		Path: "/", HttpOnly: true,
		Secure: !p.cfg.Insecure, SameSite: http.SameSiteLaxMode})
	return v
}

func (p *Provider) browserOf(r *http.Request) string {
	c, err := r.Cookie(p.browserCookie())
	if err != nil || len(c.Value) != browserIDLen {
		return ""
	}
	return c.Value
}

// requestID makes the id of a request started by the browser in ctx (see authorize).
func (p *Provider) requestID(ctx context.Context) string {
	id := randomID(24)
	browser, _ := ctx.Value(browserKey).(string)
	return id + "." + p.browserMAC(id, browser)
}

func (p *Provider) browserMAC(id, browser string) string {
	m := hmac.New(sha256.New, p.bindKey)
	m.Write([]byte(id + "." + browser))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16])
}

// sameBrowser reports whether r comes from the browser that started the request with this id.
func (p *Provider) sameBrowser(r *http.Request, requestID string) bool {
	if p.cfg.AllowOtherBrowser {
		return true
	}
	id, mac, ok := strings.Cut(requestID, ".")
	browser := p.browserOf(r)
	return ok && browser != "" && hmac.Equal([]byte(mac), []byte(p.browserMAC(id, browser)))
}
