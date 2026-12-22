package scim

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	authx "github.com/alex-savin/go-auth-x"
)

// Any filter compiles or is refused, and a compiled one can be evaluated.
func FuzzFilter(f *testing.F) {
	for _, s := range []string{`userName eq "a@x.com"`, `not (active eq true) and emails[value co "x"]`, `id pr or displayName sw "A"`,
		`members[value eq "1"]`, `((((`, `"`, `a eq`, `userName eq "\"`, strings.Repeat("(", 200)} {
		f.Add(s)
	}
	u := &authx.AuthUser{ID: "1", Sub: "scim:a", Email: "a@x.com", Name: "A"}
	g := &authx.Group{ID: "2", Name: "Admins"}
	f.Fuzz(func(t *testing.T, s string) {
		p, err := compileFilter(s)
		if err != nil {
			return
		}
		p(userResource(u))
		p(groupResource(g, func() []authx.AuthUser { return []authx.AuthUser{*u} }))
	})
}

// A PATCH that deactivates a user is applied or refused, whatever its form: never answered 2xx with
// the user still active. That is how a leaver keeps their account.
func FuzzPatchActive(f *testing.F) {
	for _, s := range [][3]string{{"replace", "active", `false`}, {"Replace", "active", `"False"`}, {"add", "", `{"active":"false"}`},
		{"remove", "active", ``}, {"replace", schemaUser + ":active", `"nope"`}, {"replace", "", `{"Active":false,"active":true}`}, {"replace", " ACTIVE ", `[false]`}} {
		f.Add(s[0], s[1], s[2])
	}
	f.Fuzz(func(t *testing.T, op, path, value string) {
		raw := json.RawMessage(value)
		if value != "" && !json.Valid(raw) {
			return
		}
		active, ok, err := activeFromOp(op, path, raw)
		if err != nil && (ok || active) {
			t.Fatalf("op %q path %q value %q: refused, yet active=%v ok=%v", op, path, value, active, ok)
		}
		if isActiveAttr(path) && !ok && err == nil {
			t.Fatalf("op %q on %q with %q was skipped", op, path, value)
		}
		var b bool
		if isActiveAttr(path) && ok && json.Unmarshal(raw, &b) == nil && b != active {
			t.Fatalf("value %q read as %v", value, active)
		}
	})
}

// The one member filter this server applies names exactly the member it removes.
func FuzzMemberPath(f *testing.F) {
	for _, s := range []string{`members[value eq "42"]`, `members[value ne "42"]`, `members[value eq "1" or value eq "2"]`, ` MEMBERS[ value EQ "a" ] `} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, path string) {
		id, ok := memberIDFromValuePath(path)
		if ok && (id == "" || strings.Contains(id, `"`) || !strings.Contains(path, `"`+id+`"`) || strings.Count(path, `"`) != 2) {
			t.Fatalf("path %q read as member %q", path, id)
		}
	})
}

// A list holds at most maxResults resources, whether the client asks for more or doesn't say, and
// paging reaches all of them.
func TestListsAreCapped(t *testing.T) {
	do := testServer(t)
	const total = maxResults + 5
	for i := range total {
		n := string(rune('a'+i/26)) + string(rune('a'+i%26))
		if w := do(http.MethodPost, "/scim/v2/Users", `{"userName":"`+n+`@x.com"}`); w.Code != http.StatusCreated {
			t.Fatalf("seed = %d %s", w.Code, w.Body.String())
		}
	}
	for q, want := range map[string]int{"": maxResults, "?count=100000": maxResults, "?count=nope": maxResults, "?count=3": 3, "?count=-1": 0, "?startIndex=201": 5} {
		m := decode(t, do(http.MethodGet, "/scim/v2/Users"+q, ""))
		if got := len(m["Resources"].([]any)); got != want || m["totalResults"].(float64) != total {
			t.Fatalf("%q lists %d of %v, want %d of %d", q, got, m["totalResults"], want, total)
		}
	}
}
