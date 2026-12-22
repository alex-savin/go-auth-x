package oidcprovider_test

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	authx "github.com/alex-savin/go-auth-x"
	"github.com/alex-savin/go-auth-x/oidcprovider"
)

// Registering can't fill the store: at the bound, old clients that never got a token make room, and
// with none to remove registration is refused. Clients in use and the app's own are left alone.
func TestUnusedClientsAreBounded(t *testing.T) {
	h := setup(t, func(c *oidcprovider.Config) { c.MaxUnusedClients = 3 })
	now := time.Now().UTC()
	add := func(id string, age time.Duration, dynamic, used bool) {
		t.Helper()
		if err := h.store.CreateOAuthClient(&authx.OAuthClient{ID: id, RedirectURIs: []string{redirect}, AuthMethod: "none",
			GrantTypes: []string{"authorization_code"}, Dynamic: dynamic, CreatedAt: now.Add(-age)}); err != nil {
			t.Fatal(err)
		}
		if used {
			if err := h.store.TouchOAuthClient(id, now.Add(-age)); err != nil {
				t.Fatal(err)
			}
		}
	}
	add("used", 48*time.Hour, true, true)
	add("own", 48*time.Hour, false, false)
	for i := range 3 {
		add(fmt.Sprintf("old%d", i), 2*time.Hour, true, false)
	}
	meta := map[string]any{"redirect_uris": []string{redirect}, "token_endpoint_auth_method": "none"}
	for i := range 3 { // the old ones make room
		if code, out := h.register(meta); code != http.StatusCreated {
			t.Fatalf("registration %d = %d %v", i+1, code, out)
		}
	}
	if code, _ := h.register(meta); code != http.StatusServiceUnavailable {
		t.Fatalf("past the bound = %d, want 503", code)
	}
	for id, want := range map[string]bool{"used": true, "own": true, "old0": false, "old2": false} {
		if _, err := h.store.OAuthClient(id); (err == nil) != want {
			t.Fatalf("client %s kept = %v, want %v", id, err == nil, want)
		}
	}
}
