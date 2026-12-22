package authx

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// Whatever ?next= holds, the redirect stays on this site.
func FuzzSanitizeNext(f *testing.F) {
	for _, s := range []string{"", "/", "/a?b=c#d", "//evil.com", `/\evil.com`, "/.//evil.com", "/a/..//evil.com", "/\t/evil.com", "/%2f/evil.com", "https://evil.com", "/?/../..//evil.com"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, next string) {
		w := httptest.NewRecorder()
		http.Redirect(w, httptest.NewRequest("GET", "https://app.example.com/auth/callback", nil), sanitizeNext(next), http.StatusFound)
		loc := w.Header().Get("Location")
		if !strings.HasPrefix(loc, "/") || strings.HasPrefix(loc, "//") || strings.ContainsAny(loc, "\\\t\r\n") {
			t.Fatalf("next %q redirects to %q", next, loc)
		}
		if u, err := url.Parse(loc); err == nil && (u.Host != "" || u.Scheme != "") {
			t.Fatalf("next %q leaves the site: %q", next, loc)
		}
	})
}
