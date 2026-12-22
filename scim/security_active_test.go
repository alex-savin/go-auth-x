package scim

import (
	"encoding/json"
	"net/http"
	"testing"
)

// A PATCH that turns `active` off does so in every form an IdP sends it — Microsoft Entra's is the
// string "False" — and one that can't be read is refused: a 200 for an op that was skipped tells the
// IdP the leaver is deprovisioned.
func TestPatchActiveForms(t *testing.T) {
	const urn = "urn:ietf:params:scim:schemas:core:2.0:User"
	for name, c := range map[string]struct {
		op     string
		code   int
		active bool
	}{
		"boolean":              {`{"op":"replace","path":"active","value":false}`, 200, false},
		"string (Entra)":       {`{"op":"Replace","path":"active","value":"False"}`, 200, false},
		"string true":          {`{"op":"Replace","path":"active","value":"True"}`, 200, true},
		"add":                  {`{"op":"Add","path":"active","value":"False"}`, 200, false},
		"path with the URN":    {`{"op":"replace","path":"` + urn + `:active","value":false}`, 200, false},
		"no path":              {`{"op":"replace","value":{"active":false}}`, 200, false},
		"no path, string":      {`{"op":"replace","value":{"active":"false"}}`, 200, false},
		"no path, other case":  {`{"op":"replace","value":{"Active":false}}`, 200, false},
		"no path, URN key":     {`{"op":"replace","value":{"` + urn + `:active":"False"}}`, 200, false},
		"another attribute":    {`{"op":"replace","path":"displayName","value":"False"}`, 200, true},
		"not a boolean":        {`{"op":"replace","path":"active","value":"no"}`, 400, true},
		"null":                 {`{"op":"replace","path":"active","value":null}`, 400, true},
		"no value":             {`{"op":"replace","path":"active"}`, 400, true},
		"no path, not boolean": {`{"op":"replace","value":{"active":0}}`, 400, true},
		"contradicting itself": {`{"op":"replace","value":{"active":true,"Active":false}}`, 400, true},
		"removed":              {`{"op":"remove","path":"active"}`, 400, true},
		"refused as a whole":   {`{"op":"replace","path":"active","value":false},{"op":"replace","path":"active","value":"no"}`, 400, true},
	} {
		t.Run(name, func(t *testing.T) {
			_, do := newTestServer(t)
			var u struct{ ID string }
			_ = json.Unmarshal(do(http.MethodPost, "/scim/v2/Users", `{"userName":"leaver@x.com","active":true}`).Body.Bytes(), &u)
			if w := do(http.MethodPatch, "/scim/v2/Users/"+u.ID, `{"Operations":[`+c.op+`]}`); w.Code != c.code {
				t.Fatalf("PATCH = %d %s, want %d", w.Code, w.Body.String(), c.code)
			}
			var got struct{ Active bool }
			_ = json.Unmarshal(do(http.MethodGet, "/scim/v2/Users/"+u.ID, "").Body.Bytes(), &got)
			if got.Active != c.active {
				t.Fatalf("active = %v, want %v", got.Active, c.active)
			}
		})
	}
}
