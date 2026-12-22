package oidcprovider_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	authx "github.com/alex-savin/go-auth-x"
	"github.com/alex-savin/go-auth-x/oidcprovider"
)

// A request goes on only in the browser that started it. Someone could otherwise start one, send its
// link to a signed-in user, and have that user's approval complete the sender's client session.
func TestRequestStaysInTheBrowserThatStartedIt(t *testing.T) {
	h := setup(t)
	cid := h.publicClient()
	h.signIn(h.web, "u@x.com", "correct horse battery staple")

	loginURL, id := h.startAs(browser(), cid)
	refused := func(what string) {
		t.Helper()
		if res := h.get(h.web, loginURL); res.StatusCode != http.StatusForbidden || res.Header.Get("Location") != "" {
			t.Fatalf("%s: login step = %d %q", what, res.StatusCode, res.Header.Get("Location"))
		}
		if _, err := h.p.Pending(context.Background(), id, h.user.Sub); err == nil {
			t.Fatalf("%s: the request waits for the user's consent", what)
		}
	}
	refused("a browser without the cookie")

	// The user's browser having requests of its own doesn't let it take on this one.
	own := h.authorize(cid, nil)
	refused("a browser with a cookie of its own")

	// Nor does a stranger, without a session, get sent to sign in for the user's request.
	if res := h.get(browser(), "/oauth/login?id="+own); res.StatusCode != http.StatusForbidden {
		t.Fatalf("a stranger opening the user's request = %d", res.StatusCode)
	}

	// Two requests at once in one browser both complete.
	second := h.authorize(cid, nil)
	for _, id := range []string{own, second} {
		next, err := h.p.Approve(context.Background(), id, h.user.Sub, oidcprovider.Decision{})
		if err != nil {
			t.Fatal(err)
		}
		// The code isn't issued in another browser, even one signed in as the same user.
		other := browser()
		h.signIn(other, "u@x.com", "correct horse battery staple")
		h.noCode("the user's other browser", h.get(other, next))
		_ = h.code(next)
	}
}

// Without a consent screen the login step approves: following a stranger's link must not.
func TestStrangersRequestIsNotApprovedUnasked(t *testing.T) {
	h := setup(t, func(c *oidcprovider.Config) { c.ConsentURL, c.Registration = nil, false })
	if _, err := h.p.RegisterClient(authx.OAuthClient{ID: "first-party", RedirectURIs: []string{redirect}, AuthMethod: "none"}); err != nil {
		t.Fatal(err)
	}
	h.signIn(h.web, "u@x.com", "correct horse battery staple")
	loginURL, _ := h.startAs(browser(), "first-party")
	if res := h.get(h.web, loginURL); res.StatusCode != http.StatusForbidden {
		t.Fatalf("login step = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
}

// Over https the cookie can't be planted by a sibling subdomain, and script can't read it.
func TestBrowserCookieAttributes(t *testing.T) {
	h := setup(t, func(c *oidcprovider.Config) { c.Insecure, c.Issuer = false, "https://id.example.com" })
	if _, err := h.p.RegisterClient(authx.OAuthClient{ID: "web", RedirectURIs: []string{"https://client.example.com/cb"}, AuthMethod: "none"}); err != nil {
		t.Fatal(err)
	}
	_, ch := pkce()
	res := h.get(browser(), "/oauth/authorize?response_type=code&client_id=web&redirect_uri=https%3A%2F%2Fclient.example.com%2Fcb&code_challenge="+ch+"&code_challenge_method=S256")
	var got *http.Cookie
	for _, c := range res.Cookies() {
		if strings.Contains(c.Name, "oauth_browser") {
			got = c
		}
	}
	if got == nil || !strings.HasPrefix(got.Name, "__Host-") || !got.Secure || !got.HttpOnly || got.Path != "/" || got.SameSite != http.SameSiteLaxMode {
		t.Fatalf("authorize = %d, cookie = %+v", res.StatusCode, got)
	}
}
