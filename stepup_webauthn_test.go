package authx_test

// Step-up with a passkey (POST /auth/reauth/webauthn/begin + /finish). The assertions here are made
// by a software authenticator: an ECDSA P-256 key answering the ceremony with authenticator data and a
// signature over it and the client data, the bytes a security key or a phone sends.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	authx "github.com/alex-savin/go-auth-x"
	"github.com/alex-savin/go-auth-x/internal/teststore"
)

const (
	testRPID   = "app.example.com" // newTestAuth's AppURL
	testOrigin = "https://app.example.com"
)

var b64 = base64.RawURLEncoding

// softKey is a passkey in software.
type softKey struct {
	id    []byte
	priv  *ecdsa.PrivateKey
	count uint32 // the signature counter it reports next
	flags byte   // authenticator data flags; UP|UV unless a test changes them
}

func newSoftKey(t *testing.T) *softKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return &softKey{id: id, priv: priv, flags: 0x01 | 0x04}
}

// register stores the key as one of the user's passkeys, with the counter it last reported.
func (k *softKey) register(t *testing.T, s *teststore.Store, userID string, signCount uint32) {
	t.Helper()
	point, err := k.priv.PublicKey.Bytes() // uncompressed: 0x04, then X and Y, 32 bytes each
	if err != nil || len(point) != 65 {
		t.Fatalf("public key: %d bytes, %v", len(point), err)
	}
	x, y := point[1:33], point[33:]
	cose, err := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.EllipticKey), Algorithm: int64(webauthncose.AlgES256)},
		Curve:         int64(webauthncose.P256), XCoord: x, YCoord: y,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddPasskey(userID, authx.Passkey{CredentialID: k.id, PublicKey: cose, AttestationType: "none", SignCount: signCount, Name: "soft key"}); err != nil {
		t.Fatal(err)
	}
}

// answer signs a ceremony's options (a begin endpoint's JSON) for origin, as the browser and the
// authenticator together would, and returns the body for the finish endpoint.
func (k *softKey) answer(t *testing.T, options map[string]any, origin string, userHandle []byte) map[string]any {
	t.Helper()
	pk, _ := options["publicKey"].(map[string]any)
	challenge, _ := pk["challenge"].(string)
	if challenge == "" {
		t.Fatalf("no challenge in %v", options)
	}
	client, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": challenge, "origin": origin, "crossOrigin": false})
	rp := sha256.Sum256([]byte(testRPID))
	auth := append(rp[:], k.flags)
	auth = binary.BigEndian.AppendUint32(auth, k.count)
	clientHash := sha256.Sum256(client)
	digest := sha256.Sum256(append(bytes.Clone(auth), clientHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	resp := map[string]any{"clientDataJSON": b64.EncodeToString(client), "authenticatorData": b64.EncodeToString(auth), "signature": b64.EncodeToString(sig)}
	if userHandle != nil {
		resp["userHandle"] = b64.EncodeToString(userHandle)
	}
	return map[string]any{"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key", "response": resp, "clientExtensionResults": map[string]any{}}
}

// stepUpWithPasskey runs the step-up ceremony with k and returns the finish answer.
func stepUpWithPasskey(t *testing.T, c *client, k *softKey, origin string) *httptest.ResponseRecorder {
	t.Helper()
	w := c.do("POST", "/auth/reauth/webauthn/begin", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("reauth/webauthn/begin = %d %s", w.Code, w.Body.String())
	}
	return c.do("POST", "/auth/reauth/webauthn/finish", k.answer(t, decode(t, w), origin, nil))
}

// fresh asks the authenticator whether the client's cookies carry a fresh step-up, as
// RequireStepUpHTTP does in front of a consumer's route.
func fresh(a *authx.Authenticator, c *client) bool {
	r := httptest.NewRequest("POST", "/consumer/sensitive", nil)
	for k, v := range c.cookies {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	return a.StepUpFresh(r, 5*time.Minute)
}

// The happy path: a signed-in user steps up with their passkey, which RequireStepUpHTTP accepts.
func TestReauthWithPasskey(t *testing.T) {
	a, s, _ := newTestAuth(t)
	u := seedUser(t, s, "pk@example.com", "a long passphrase", true)
	k := newSoftKey(t)
	k.register(t, s, u.ID, 0)
	c := newClient(t, a)
	c.login("pk@example.com", "a long passphrase")
	if fresh(a, c) {
		t.Fatal("fresh before any step-up")
	}
	k.count = 1
	if w := stepUpWithPasskey(t, c, k, testOrigin); w.Code != http.StatusOK {
		t.Fatalf("finish = %d %s", w.Code, w.Body.String())
	}
	if !fresh(a, c) {
		t.Fatal("a passkey step-up is not fresh for RequireStepUpHTTP")
	}
	// The sign-in methods say passkey step-up is on offer.
	cfg := decode(t, c.do("GET", "/auth/config", nil))
	if re, _ := cfg["reauth"].(map[string]any); re["passkey"] != true || re["password"] != true || re["passkeyForAccount"] != false {
		t.Fatalf("/auth/config reauth = %v", cfg["reauth"])
	}
}

// The library's own account changes are unchanged: a passkey step-up does not let a password user add
// a sign-in method (that still takes their password, or a TOTP user's code).
func TestPasskeyStepUpLeavesAccountRulesAlone(t *testing.T) {
	a, s, _ := newTestAuth(t)
	u := seedUser(t, s, "rules@example.com", "a long passphrase", true)
	k := newSoftKey(t)
	k.register(t, s, u.ID, 0)
	c := newClient(t, a)
	c.login("rules@example.com", "a long passphrase")
	if w := stepUpWithPasskey(t, c, k, testOrigin); w.Code != http.StatusOK {
		t.Fatalf("finish = %d %s", w.Code, w.Body.String())
	}
	if w := c.do("POST", "/auth/2fa/totp/begin", nil); w.Code != http.StatusForbidden {
		t.Fatalf("totp/begin after a passkey step-up = %d %s; want 403 reauth_required, as before", w.Code, w.Body.String())
	}
	c.reauth("a long passphrase")
	if w := c.do("POST", "/auth/2fa/totp/begin", nil); w.Code != http.StatusOK {
		t.Fatalf("totp/begin after a password step-up = %d %s", w.Code, w.Body.String())
	}
}

// A user whose only sign-in method is passkeys can now pass RequireStepUpHTTP, and keeps today's rules
// for the library's account changes (a first password needs no step-up: they have no other factor).
func TestPasskeyOnlyUser(t *testing.T) {
	a, s, _ := newTestAuth(t)
	u := seedUser(t, s, "only@example.com", "", true)
	k := newSoftKey(t)
	k.register(t, s, u.ID, 0)
	handle, err := s.EnsureWebauthnHandle(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	c := newClient(t, a)
	w := c.do("POST", "/auth/webauthn/login/begin", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("login/begin = %d %s", w.Code, w.Body.String())
	}
	k.count = 1
	if w := c.do("POST", "/auth/webauthn/login/finish", k.answer(t, decode(t, w), testOrigin, handle)); w.Code != http.StatusOK {
		t.Fatalf("login/finish = %d %s", w.Code, w.Body.String())
	}
	if c.do("POST", "/auth/reauth", map[string]any{"password": "anything at all"}).Code != http.StatusForbidden {
		t.Fatal("a passkey-only user stepped up without a password")
	}
	k.count = 2
	if w := stepUpWithPasskey(t, c, k, testOrigin); w.Code != http.StatusOK || !fresh(a, c) {
		t.Fatalf("passkey step-up = %d %s", w.Code, w.Body.String())
	}
	if w := c.do("POST", "/auth/api/account/password", map[string]any{"new": "now a long passphrase"}); w.Code != http.StatusOK {
		t.Fatalf("first password = %d %s", w.Code, w.Body.String())
	}
}

// What must fail: no session, no passkey, a replayed answer, someone else's key, a key that is not
// registered, an answer from another origin, no user verification, and a cloned key.
func TestReauthPasskeyRefusals(t *testing.T) {
	a, s, _ := newTestAuth(t)
	u := seedUser(t, s, "who@example.com", "a long passphrase", true)
	k := newSoftKey(t)
	k.register(t, s, u.ID, 10)
	other := seedUser(t, s, "other@example.com", "a long passphrase", true)
	theirs := newSoftKey(t)
	theirs.register(t, s, other.ID, 0)

	anon := newClient(t, a)
	anon.cookies["sweep_csrf"] = "anon" // past the CSRF check, so the handler's own answer shows
	if w := anon.do("POST", "/auth/reauth/webauthn/begin", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("begin without a session = %d", w.Code)
	}
	if w := anon.do("POST", "/auth/reauth/webauthn/finish", map[string]any{}); w.Code != http.StatusUnauthorized {
		t.Fatalf("finish without a session = %d", w.Code)
	}

	seedUser(t, s, "none@example.com", "a long passphrase", true)
	nc := newClient(t, a)
	nc.login("none@example.com", "a long passphrase")
	if w := nc.do("POST", "/auth/reauth/webauthn/begin", nil); w.Code != http.StatusBadRequest {
		t.Fatalf("begin with no passkey = %d", w.Code)
	}

	c := newClient(t, a)
	c.login("who@example.com", "a long passphrase")
	try := func(name string, key *softKey, origin string, want int) {
		t.Helper()
		if w := stepUpWithPasskey(t, c, key, origin); w.Code != want {
			t.Fatalf("%s: finish = %d %s, want %d", name, w.Code, w.Body.String(), want)
		}
		if want != http.StatusOK && fresh(a, c) {
			t.Fatalf("%s: a refused answer left a fresh step-up", name)
		}
	}

	theirs.count = 1
	try("someone else's key", theirs, testOrigin, http.StatusForbidden)
	stray := newSoftKey(t)
	try("an unregistered key", stray, testOrigin, http.StatusForbidden)
	k.count = 11
	try("another origin", k, "https://evil.example", http.StatusForbidden)
	k.flags = 0x01 // user present, not verified
	k.count = 12
	try("no user verification", k, testOrigin, http.StatusForbidden)
	k.flags = 0x01 | 0x04
	k.count = 5 // below the stored 10: a copy of the key
	if w := stepUpWithPasskey(t, c, k, testOrigin); w.Code != http.StatusForbidden || !bytes.Contains(w.Body.Bytes(), []byte("security check")) {
		t.Fatalf("a cloned key: finish = %d %s, want the clone refusal", w.Code, w.Body.String())
	}

	// A good answer, then the same request again: the challenge is spent.
	k.count = 20
	w := c.do("POST", "/auth/reauth/webauthn/begin", nil)
	body := k.answer(t, decode(t, w), testOrigin, nil)
	flow := c.cookies["sweep_wauthn_flow"]
	if w := c.do("POST", "/auth/reauth/webauthn/finish", body); w.Code != http.StatusOK {
		t.Fatalf("good answer = %d %s", w.Code, w.Body.String())
	}
	c.cookies["sweep_wauthn_flow"] = flow
	if w := c.do("POST", "/auth/reauth/webauthn/finish", body); w.Code != http.StatusBadRequest {
		t.Fatalf("replay = %d %s", w.Code, w.Body.String())
	}
}

// A passkey step-up is the user's own: it does not elevate another session.
func TestPasskeyStepUpIsBoundToTheSession(t *testing.T) {
	a, s, _ := newTestAuth(t)
	u := seedUser(t, s, "me@example.com", "a long passphrase", true)
	k := newSoftKey(t)
	k.register(t, s, u.ID, 0)
	seedUser(t, s, "you@example.com", "a long passphrase", true)
	me, you := newClient(t, a), newClient(t, a)
	me.login("me@example.com", "a long passphrase")
	you.login("you@example.com", "a long passphrase")
	k.count = 1
	if w := stepUpWithPasskey(t, me, k, testOrigin); w.Code != http.StatusOK {
		t.Fatalf("finish = %d %s", w.Code, w.Body.String())
	}
	you.cookies["sweep_stepup"] = me.cookies["sweep_stepup"]
	if fresh(a, you) {
		t.Fatal("my passkey step-up elevated your session")
	}
}

// signInWithPasskey signs c in as the passkey k's user (handle: their WebAuthn user handle).
func signInWithPasskey(t *testing.T, c *client, k *softKey, handle []byte) {
	t.Helper()
	w := c.do("POST", "/auth/webauthn/login/begin", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("login/begin = %d %s", w.Code, w.Body.String())
	}
	if w := c.do("POST", "/auth/webauthn/login/finish", k.answer(t, decode(t, w), testOrigin, handle)); w.Code != http.StatusOK {
		t.Fatalf("login/finish = %d %s", w.Code, w.Body.String())
	}
}

// Under Config.PasskeyAccountStepUp a user whose only sign-in method is passkeys steps up with one
// before the library's account changes: a stolen session can no longer add a password or a passkey of
// its own, move the email address, or delete the account. Once they have a password, it is again the
// password (or a code) that counts.
func TestPasskeyAccountStepUp(t *testing.T) {
	a, s, _ := newTestAuthWith(t, func(c *authx.Config) { c.PasskeyAccountStepUp = true })
	u := seedUser(t, s, "only@example.com", "", true)
	k := newSoftKey(t)
	k.register(t, s, u.ID, 0)
	handle, err := s.EnsureWebauthnHandle(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	c := newClient(t, a)
	k.count = 1
	signInWithPasskey(t, c, k, handle)

	cfg := decode(t, c.do("GET", "/auth/config", nil))
	if re, _ := cfg["reauth"].(map[string]any); re["passkeyForAccount"] != true {
		t.Fatalf("/auth/config reauth = %v", cfg["reauth"])
	}

	changes := []struct {
		name, method, path string
		body               any
	}{
		{"first password", "POST", "/auth/api/account/password", map[string]any{"new": "now a long passphrase"}},
		{"TOTP enrolment", "POST", "/auth/2fa/totp/begin", nil},
		{"another passkey", "POST", "/auth/webauthn/register/begin", nil},
		{"email change", "POST", "/auth/api/account/email", map[string]any{"newEmail": "moved@example.com"}},
		{"account deletion", "DELETE", "/auth/api/account", nil},
	}
	for _, ch := range changes {
		if w := c.do(ch.method, ch.path, ch.body); w.Code != http.StatusForbidden || !bytes.Contains(w.Body.Bytes(), []byte("reauth_required")) {
			t.Fatalf("%s without a step-up = %d %s, want 403 reauth_required", ch.name, w.Code, w.Body.String())
		}
	}

	k.count = 2
	if w := stepUpWithPasskey(t, c, k, testOrigin); w.Code != http.StatusOK {
		t.Fatalf("passkey step-up = %d %s", w.Code, w.Body.String())
	}
	for _, ch := range changes[1:4] {
		if w := c.do(ch.method, ch.path, ch.body); w.Code != http.StatusOK {
			t.Fatalf("%s after a passkey step-up = %d %s", ch.name, w.Code, w.Body.String())
		}
	}
	if w := c.do("POST", "/auth/api/account/password", map[string]any{"new": "now a long passphrase"}); w.Code != http.StatusOK {
		t.Fatalf("first password after a passkey step-up = %d %s", w.Code, w.Body.String())
	}
	// Now they have a password: a passkey step-up is no longer enough to delete the account.
	if w := c.do("DELETE", "/auth/api/account", nil); w.Code != http.StatusForbidden {
		t.Fatalf("deletion with a passkey step-up, password set = %d %s", w.Code, w.Body.String())
	}
	c.reauth("now a long passphrase")
	if w := c.do("DELETE", "/auth/api/account", nil); w.Code != http.StatusOK {
		t.Fatalf("deletion after a password step-up = %d %s", w.Code, w.Body.String())
	}
}

// The flag changes nothing for a user with a password: a passkey step-up still does not count for
// the library's account changes.
func TestPasskeyAccountStepUpLeavesPasswordUsersAlone(t *testing.T) {
	a, s, _ := newTestAuthWith(t, func(c *authx.Config) { c.PasskeyAccountStepUp = true })
	u := seedUser(t, s, "both@example.com", "a long passphrase", true)
	k := newSoftKey(t)
	k.register(t, s, u.ID, 0)
	c := newClient(t, a)
	c.login("both@example.com", "a long passphrase")
	k.count = 1
	if w := stepUpWithPasskey(t, c, k, testOrigin); w.Code != http.StatusOK {
		t.Fatalf("passkey step-up = %d %s", w.Code, w.Body.String())
	}
	for _, path := range []string{"/auth/2fa/totp/begin", "/auth/webauthn/register/begin"} {
		if w := c.do("POST", path, nil); w.Code != http.StatusForbidden {
			t.Fatalf("%s after a passkey step-up = %d %s; want 403", path, w.Code, w.Body.String())
		}
	}
	if w := c.do("DELETE", "/auth/api/account", nil); w.Code != http.StatusForbidden {
		t.Fatalf("deletion after a passkey step-up = %d %s; want 403", w.Code, w.Body.String())
	}
}
