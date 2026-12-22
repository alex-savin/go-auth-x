package gormstore

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func rawSecret(t *testing.T, s *Store, userID string) string {
	t.Helper()
	n, _ := parseID(userID)
	var row TOTPCredential
	if err := s.db.First(&row, "user_id = ?", n).Error; err != nil {
		t.Fatal(err)
	}
	return row.Secret
}

// With a key, TOTP secrets are sealed in the database — those already there too — and stay readable
// through a change of key; without the key the store doesn't open.
func TestTOTPSecretsAreSealed(t *testing.T) {
	db := testDB(t)
	k1, k2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	const secret = "JBSWY3DPEHPK3PXP"

	plain, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := plain.CreateLocalUser("a@x.com", "A")
	v, _ := plain.CreateLocalUser("b@x.com", "B")
	if err := plain.SetTOTPSecret(u.ID, secret); err != nil {
		t.Fatal(err)
	}
	if err := plain.EnableTOTP(u.ID); err != nil {
		t.Fatal(err)
	}

	reads := func(s *Store, id string) {
		t.Helper()
		if raw := rawSecret(t, s, id); strings.Contains(raw, secret) || !strings.HasPrefix(raw, sealedTOTP+s.totp[0].id) {
			t.Fatalf("stored as %q", raw)
		}
		if info, err := s.TOTP(id); err != nil || info.Secret != secret {
			t.Fatalf("TOTP = %+v, %v", info, err)
		}
	}
	s1, err := New(db, WithTOTPKey(k1))
	if err != nil {
		t.Fatal(err)
	}
	reads(s1, u.ID)
	if info, _ := s1.TOTP(u.ID); !info.Enabled {
		t.Fatal("sealing the secret turned TOTP off")
	}
	if err := s1.SetTOTPSecret(v.ID, secret); err != nil { // a new enrolment
		t.Fatal(err)
	}
	reads(s1, v.ID)

	// A sealed secret is its user's: copied to another row it doesn't open.
	vn, _ := parseID(v.ID)
	own := rawSecret(t, s1, v.ID)
	setRaw := func(raw string) { db.Model(&TOTPCredential{}).Where("user_id = ?", vn).Update("secret", raw) }
	setRaw(rawSecret(t, s1, u.ID))
	if _, err := s1.TOTP(v.ID); err == nil {
		t.Fatal("another user's sealed secret opened")
	}
	setRaw(own)

	if _, err := New(db); !errors.Is(err, ErrTOTPKey) {
		t.Fatalf("New without the key = %v, want ErrTOTPKey", err)
	}
	if _, err := New(db, WithTOTPKey(k2)); !errors.Is(err, ErrTOTPKey) {
		t.Fatalf("New with another key = %v, want ErrTOTPKey", err)
	}
	s2, err := New(db, WithTOTPKey(k2, k1))
	if err != nil {
		t.Fatal(err)
	}
	reads(s2, u.ID)
	reads(s2, v.ID)
	if _, err := New(db, WithTOTPKey(k2)); err != nil { // the old key can go
		t.Fatal(err)
	}
	if _, err := New(db, WithTOTPKey([]byte("short"))); err == nil {
		t.Fatal("a short key was accepted")
	}
}

// Expired tokens and email codes are removed as new ones are written; live ones, and those only just
// expired, stay.
func TestExpiredTokensArePurged(t *testing.T) {
	db := testDB(t)
	s, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i, exp := range []time.Time{now.Add(-48 * time.Hour), now.Add(-30 * time.Hour), now.Add(-time.Minute), now.Add(time.Hour)} {
		if err := db.Create(&AuthToken{Purpose: "p", TokenHash: []byte{byte(i)}, ExpiresAt: exp}).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Create(&EmailOTP{Purpose: "p", Email: "old@x.com", ExpiresAt: now.Add(-48 * time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.CreateToken("p", "", "", []byte("new"), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var tokens, codes int64
	db.Model(&AuthToken{}).Count(&tokens)
	db.Model(&EmailOTP{}).Count(&codes)
	if tokens != 3 || codes != 0 {
		t.Fatalf("left %d tokens and %d codes, want 3 and 0", tokens, codes)
	}
	if _, err := s.ConsumeToken("p", []byte{3}); err != nil {
		t.Fatalf("a live token was removed: %v", err)
	}
}

func testDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "authx.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	return db
}
