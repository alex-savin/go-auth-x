// Package gormstore is a reference GORM-backed implementation of authx.CredentialStore plus a
// safe reference Authorizer (identity upsert with verified-email account-linking). It is
// self-contained: all tables are prefixed authx_ and migrated by New, so it drops into any
// Postgres/SQLite GORM app without colliding with existing tables.
package gormstore

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	authx "github.com/alex-savin/go-auth-x"
)

// --- models (self-contained, authx_-prefixed) ---

// User is the opaque principal. Sub is the join key everywhere: the OIDC subject for IdP
// logins, or "local:<uuid>" for in-app credentials.
type User struct {
	ID             uint       `gorm:"primaryKey"`
	Sub            string     `gorm:"uniqueIndex"`
	Email          string     `gorm:"index"`
	Name           string     `gorm:""`
	EmailVerified  bool       `gorm:""`
	WebauthnHandle []byte     `gorm:""`
	Disabled       bool       `gorm:""`
	Banned         bool       `gorm:""`
	BannedUntil    *time.Time `gorm:""` // nil = permanent when Banned, or unused when !Banned
	BanReason      string     `gorm:""`
	CreatedAt      time.Time  `gorm:""`
	UpdatedAt      time.Time  `gorm:""` // gorm auto-updates on save; surfaced as SCIM meta.lastModified
	LastLoginAt    time.Time  `gorm:""`
}

func (User) TableName() string { return "authx_users" }

type PasswordCredential struct {
	ID        uint   `gorm:"primaryKey"`
	UserID    uint   `gorm:"uniqueIndex"`
	Hash      string `gorm:""`
	Algo      string `gorm:""`
	CreatedAt time.Time
	UpdatedAt time.Time
}

func (PasswordCredential) TableName() string { return "authx_password_credentials" }

type WebauthnCredential struct {
	ID              uint   `gorm:"primaryKey"`
	UserID          uint   `gorm:"index"`
	CredentialID    []byte `gorm:"uniqueIndex"`
	PublicKey       []byte
	AttestationType string
	AAGUID          []byte
	SignCount       uint32
	Transports      string
	BackupEligible  bool
	BackupState     bool
	Name            string
	CreatedAt       time.Time
	LastUsedAt      time.Time
}

func (WebauthnCredential) TableName() string { return "authx_webauthn_credentials" }

type OAuthIdentity struct {
	ID        uint   `gorm:"primaryKey"`
	UserID    uint   `gorm:"index"`
	Provider  string `gorm:"uniqueIndex:idx_authx_provider_subject"`
	Subject   string `gorm:"uniqueIndex:idx_authx_provider_subject"`
	Email     string
	CreatedAt time.Time
}

func (OAuthIdentity) TableName() string { return "authx_oauth_identities" }

type AuthToken struct {
	ID         uint      `gorm:"primaryKey"`
	Purpose    string    `gorm:"index"`
	UserID     uint      `gorm:"index"`
	Email      string    `gorm:"index"`
	TokenHash  []byte    `gorm:"uniqueIndex"`
	ExpiresAt  time.Time `gorm:"index"`
	ConsumedAt *time.Time
	CreatedAt  time.Time
}

func (AuthToken) TableName() string { return "authx_tokens" }

// EmailOTP is a short numeric one-time code, scoped by (purpose,email) with an attempt counter. Unlike
// AuthToken (a 256-bit secret matched globally by hash), a 6-digit code MUST be user-scoped or a
// guessed value would match any user's concurrent code, so the natural key is (purpose,email).
type EmailOTP struct {
	ID          uint      `gorm:"primaryKey"`
	Purpose     string    `gorm:"uniqueIndex:idx_authx_email_otp,priority:1"`
	Email       string    `gorm:"uniqueIndex:idx_authx_email_otp,priority:2"`
	CodeHash    []byte    `gorm:""`
	Attempts    int       `gorm:""`
	MaxAttempts int       `gorm:""`
	ExpiresAt   time.Time `gorm:"index"`
	CreatedAt   time.Time
}

func (EmailOTP) TableName() string { return "authx_email_otps" }

type LoginAudit struct {
	ID        uint   `gorm:"primaryKey"`
	UserID    uint   `gorm:"index"`
	Email     string `gorm:"index"`
	IP        string `gorm:"index"`
	Method    string
	Event     string
	Success   bool
	Detail    string
	CreatedAt time.Time `gorm:"index"`
}

func (LoginAudit) TableName() string { return "authx_login_audit" }

// --- store ---

// Store implements authx.CredentialStore over GORM.
type Store struct {
	db   *gorm.DB
	totp totpKeys // seal the TOTP secrets (WithTOTPKey); none stores them as they are

	purgeMu  sync.Mutex
	purgedAt time.Time // when expired tokens were last removed (see purgeExpired)
}

// Option configures New.
type Option func(*Store) error

// compile-time proof the GORM store satisfies the interface.
var _ authx.CredentialStore = (*Store)(nil)

// New migrates the authx tables and returns a Store. It also enforces one user per email
// (defense in depth for account-linking safety); New fails closed if the target DB already
// holds duplicate emails.
func New(db *gorm.DB, opts ...Option) (*Store, error) {
	s := &Store{db: db}
	for _, o := range opts {
		if err := o(s); err != nil {
			return nil, err
		}
	}
	if err := db.AutoMigrate(
		&User{}, &PasswordCredential{}, &WebauthnCredential{}, &OAuthIdentity{}, &AuthToken{}, &EmailOTP{}, &LoginAudit{},
	); err != nil {
		return nil, err
	}
	// One account per address — but any number without one (an identity that asserts no email), so
	// the index is partial. It replaces the earlier full index of the same purpose.
	if err := db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS uniq_authx_users_email_set ON authx_users (email) WHERE email <> ''`).Error; err != nil {
		return nil, err
	}
	if err := db.Exec(`DROP INDEX IF EXISTS uniq_authx_users_email`).Error; err != nil {
		return nil, err
	}
	if err := s.migrateDirectory(); err != nil {
		return nil, err
	}
	if err := s.migrateTwoFactor(); err != nil {
		return nil, err
	}
	if err := s.migrateSessions(); err != nil {
		return nil, err
	}
	if err := s.migrateOrgs(); err != nil {
		return nil, err
	}
	if err := s.migrateOAuth(); err != nil {
		return nil, err
	}
	return s, nil
}

func normalizeEmail(e string) string { return authx.NormalizeEmail(e) }

func newPrincipalID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// --- opaque-ID boundary helpers ---
//
// Every public entity ID is an opaque string, but the reference store keeps numeric PKs and converts
// at this boundary (no uuid migration; see authx.AuthUser.ID). idStr renders a PK; parseID maps an
// opaque ID back to its PK. A malformed or zero ID is an ID that cannot exist, so callers treat !ok
// as the relevant miss (ErrNoUser / ErrNoGroup / ErrNoOrg / …) or a no-op — NEVER as PK 0.

func idStr(id uint) string { return strconv.FormatUint(uint64(id), 10) }

func parseID(s string) (uint, bool) {
	n, err := strconv.ParseUint(s, 10, 64)
	// Canonical form only: "01" must not name the entity "1" (it would slip past a string
	// comparison of ids, e.g. the last-owner guard), nor may a 64-bit id wrap a 32-bit uint.
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != s || uint64(uint(n)) != n {
		return 0, false
	}
	return uint(n), true
}

// userIDStr renders a stored user-linkage PK as its opaque ID, mapping the 0 "no user" sentinel (an
// audit row / token / session not tied to an account) to the reserved empty string.
func userIDStr(id uint) string {
	if id == 0 {
		return ""
	}
	return idStr(id)
}

// userPK maps an opaque user ID to its storage PK for a user LINKAGE that may be absent. The reserved
// "" means "no user" (stored as 0); a non-empty but unparseable ID cannot exist (ok=false).
func userPK(id string) (uint, bool) {
	if id == "" {
		return 0, true
	}
	return parseID(id)
}

func toAuthUser(u *User) *authx.AuthUser {
	au := &authx.AuthUser{ID: idStr(u.ID), Sub: u.Sub, Email: u.Email, Name: u.Name, EmailVerified: u.EmailVerified, Disabled: u.Disabled, Banned: u.Banned, BanReason: u.BanReason, CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt}
	if u.BannedUntil != nil {
		au.BannedUntil = *u.BannedUntil
	}
	return au
}

func (s *Store) UserByEmail(email string) (*authx.AuthUser, error) {
	var u User
	if err := s.db.Where("email = ?", normalizeEmail(email)).First(&u).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, authx.ErrNoUser
		}
		return nil, err
	}
	return toAuthUser(&u), nil
}

func (s *Store) UserBySub(sub string) (*authx.AuthUser, error) {
	var u User
	if err := s.db.Where("sub = ?", sub).First(&u).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, authx.ErrNoUser
		}
		return nil, err
	}
	return toAuthUser(&u), nil
}

func (s *Store) CreateLocalUser(email, name string) (*authx.AuthUser, error) {
	email = normalizeEmail(email)
	// Pre-check one-user-per-email so a duplicate returns the typed ErrEmailConflict (parity with the
	// in-memory store); the unique index stays the fail-closed backstop under races.
	if _, err := s.UserByEmail(email); err == nil {
		return nil, authx.ErrEmailConflict
	} else if !errors.Is(err, authx.ErrNoUser) {
		return nil, err
	}
	u := User{Sub: "local:" + newPrincipalID(), Email: email, Name: name, CreatedAt: time.Now()}
	if err := s.db.Create(&u).Error; err != nil {
		if _, e2 := s.UserByEmail(email); e2 == nil { // a concurrent create won the race
			return nil, authx.ErrEmailConflict
		}
		return nil, err
	}
	return toAuthUser(&u), nil
}

func (s *Store) SetEmailVerified(userID string, verified bool) error {
	n, ok := parseID(userID)
	if !ok {
		return authx.ErrNoUser
	}
	return s.db.Model(&User{}).Where("id = ?", n).Update("email_verified", verified).Error
}

func (s *Store) EnsureWebauthnHandle(userID string) ([]byte, error) {
	n, ok := parseID(userID)
	if !ok {
		return nil, authx.ErrNoUser
	}
	var u User
	if err := s.db.First(&u, n).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, authx.ErrNoUser
		}
		return nil, err
	}
	if len(u.WebauthnHandle) > 0 {
		return u.WebauthnHandle, nil
	}
	h := make([]byte, 32)
	if _, err := rand.Read(h); err != nil {
		return nil, err
	}
	if err := s.db.Model(&User{}).Where("id = ?", n).Update("webauthn_handle", h).Error; err != nil {
		return nil, err
	}
	return h, nil
}

func (s *Store) UserByWebauthnHandle(handle []byte) (*authx.AuthUser, error) {
	var u User
	if err := s.db.Where("webauthn_handle = ?", handle).First(&u).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, authx.ErrNoUser
		}
		return nil, err
	}
	return toAuthUser(&u), nil
}

func toPasskey(w *WebauthnCredential) authx.Passkey {
	return authx.Passkey{
		ID: idStr(w.ID), CredentialID: w.CredentialID, PublicKey: w.PublicKey, AttestationType: w.AttestationType,
		AAGUID: w.AAGUID, SignCount: w.SignCount, Transports: w.Transports,
		BackupEligible: w.BackupEligible, BackupState: w.BackupState, Name: w.Name,
		CreatedAt: w.CreatedAt, LastUsedAt: w.LastUsedAt,
	}
}

func (s *Store) Passkeys(userID string) ([]authx.Passkey, error) {
	n, ok := parseID(userID)
	if !ok {
		return []authx.Passkey{}, nil
	}
	var rows []WebauthnCredential
	if err := s.db.Where("user_id = ?", n).Order("created_at").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]authx.Passkey, 0, len(rows))
	for i := range rows {
		out = append(out, toPasskey(&rows[i]))
	}
	return out, nil
}

func (s *Store) AddPasskey(userID string, p authx.Passkey) error {
	n, ok := parseID(userID)
	if !ok {
		return authx.ErrNoUser
	}
	now := time.Now()
	return s.db.Create(&WebauthnCredential{
		UserID: n, CredentialID: p.CredentialID, PublicKey: p.PublicKey, AttestationType: p.AttestationType,
		AAGUID: p.AAGUID, SignCount: p.SignCount, Transports: p.Transports,
		BackupEligible: p.BackupEligible, BackupState: p.BackupState, Name: p.Name,
		CreatedAt: now, LastUsedAt: now,
	}).Error
}

func (s *Store) TouchPasskey(credentialID []byte, signCount uint32) error {
	// One atomic UPDATE: always refresh last-used, but advance the sign count only forward (it's
	// monotonic per WebAuthn) so a stale/replayed assertion can't regress it under concurrency.
	return s.db.Model(&WebauthnCredential{}).Where("credential_id = ?", credentialID).
		Updates(map[string]any{
			"sign_count":   gorm.Expr("CASE WHEN sign_count < ? THEN ? ELSE sign_count END", signCount, signCount),
			"last_used_at": time.Now(),
		}).Error
}

func (s *Store) RemovePasskey(userID, id string) error {
	uid, ok := parseID(userID)
	if !ok {
		return nil
	}
	kid, ok := parseID(id)
	if !ok {
		return nil
	}
	return s.db.Where("id = ? AND user_id = ?", kid, uid).Delete(&WebauthnCredential{}).Error
}

func (s *Store) PasswordHash(userID string) (string, string, error) {
	n, ok := parseID(userID)
	if !ok {
		return "", "", authx.ErrNoCredential
	}
	var pc PasswordCredential
	if err := s.db.Where("user_id = ?", n).First(&pc).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "", "", authx.ErrNoCredential
		}
		return "", "", err
	}
	return pc.Hash, pc.Algo, nil
}

func (s *Store) SetPasswordHash(userID, hash, algo string) error {
	n, ok := parseID(userID)
	if !ok {
		return authx.ErrNoUser
	}
	if hash == "" { // removes the password (see authx.CredentialStore.SetPasswordHash)
		return s.db.Where("user_id = ?", n).Delete(&PasswordCredential{}).Error
	}
	now := time.Now()
	return s.db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "user_id"}},
		DoUpdates: clause.AssignmentColumns([]string{"hash", "algo", "updated_at"}),
	}).Create(&PasswordCredential{UserID: n, Hash: hash, Algo: algo, CreatedAt: now, UpdatedAt: now}).Error
}

var _ authx.SignupStore = (*Store)(nil)
var _ authx.TokenRevoker = (*Store)(nil)

// DeleteTokens removes a user's unredeemed tokens of one purpose (authx.TokenRevoker).
func (s *Store) DeleteTokens(purpose, userID string) error {
	n, ok := parseID(userID)
	if !ok {
		return nil
	}
	return s.db.Where("purpose = ? AND user_id = ? AND consumed_at IS NULL", purpose, n).Delete(&AuthToken{}).Error
}

// SetPasswordHashIfUnverified sets the password of an account whose email is not verified, and
// reports false (writing nothing) for a verified or missing one. The check and the write are one
// statement (an insert that selects the user's row only while it is unverified), so it holds
// whatever the database's transactions do: a signup's password lands before the mailbox is proven
// (and VerifyEmailKeepingPassword, which marks the email verified first, then drops it) or not at all.
func (s *Store) SetPasswordHashIfUnverified(userID, hash, algo string) (bool, error) {
	n, ok := parseID(userID)
	if !ok || hash == "" {
		return false, nil
	}
	now := time.Now()
	q := `INSERT INTO authx_password_credentials (user_id, hash, algo, created_at, updated_at)
SELECT id, ?, ?, ?, ? FROM authx_users WHERE id = ? AND email_verified = ?
ON CONFLICT (user_id) DO UPDATE SET hash = excluded.hash, algo = excluded.algo, updated_at = excluded.updated_at`
	if s.db.Name() == "mysql" {
		q = `INSERT INTO authx_password_credentials (user_id, hash, algo, created_at, updated_at)
SELECT * FROM (SELECT id, ? AS hash, ? AS algo, ? AS created_at, ? AS updated_at FROM authx_users WHERE id = ? AND email_verified = ?) AS v
ON DUPLICATE KEY UPDATE hash = v.hash, algo = v.algo, updated_at = v.updated_at`
	}
	res := s.db.Exec(q, hash, algo, now, now, n, false)
	return res.Error == nil && res.RowsAffected > 0, res.Error
}

// VerifyEmailKeepingPassword marks the email verified and, in the same transaction, removes the
// account's password unless its stored hash is keepHash ("" keeps none).
func (s *Store) VerifyEmailKeepingPassword(userID, keepHash string) error {
	n, ok := parseID(userID)
	if !ok {
		return authx.ErrNoUser
	}
	return s.db.Transaction(func(tx *gorm.DB) error {
		res := tx.Model(&User{}).Where("id = ?", n).Updates(map[string]any{"email_verified": true, "updated_at": time.Now()})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return authx.ErrNoUser
		}
		drop := tx.Where("user_id = ?", n)
		if keepHash != "" {
			drop = drop.Where("hash <> ?", keepHash)
		}
		return drop.Delete(&PasswordCredential{}).Error
	})
}

func (s *Store) UserByOAuth(provider, subject string) (*authx.AuthUser, error) {
	var oa OAuthIdentity
	if err := s.db.Where("provider = ? AND subject = ?", provider, subject).First(&oa).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, authx.ErrNoUser
		}
		return nil, err
	}
	var u User
	if err := s.db.First(&u, oa.UserID).Error; err != nil {
		return nil, err
	}
	return toAuthUser(&u), nil
}

func (s *Store) LinkOAuth(userID, provider, subject, email string) error {
	n, ok := parseID(userID)
	if !ok {
		return authx.ErrNoUser
	}
	return s.db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "provider"}, {Name: "subject"}},
		DoNothing: true,
	}).Create(&OAuthIdentity{UserID: n, Provider: provider, Subject: subject, Email: normalizeEmail(email), CreatedAt: time.Now()}).Error
}

func (s *Store) CreateToken(purpose, userID, email string, tokenHash []byte, expiresAt time.Time) error {
	// "" is the reserved "no user" token (magic-link/verify keyed by email); store it as user_id 0.
	n, ok := userPK(userID)
	if !ok {
		return authx.ErrNoUser
	}
	s.purgeExpired()
	return s.db.Create(&AuthToken{
		Purpose: purpose, UserID: n, Email: normalizeEmail(email),
		TokenHash: tokenHash, ExpiresAt: expiresAt, CreatedAt: time.Now(),
	}).Error
}

const (
	purgeEvery = time.Minute    // at most this often in one process
	purgeBatch = 500            // rows of each table a run removes
	purgeAfter = 24 * time.Hour // how long an expired row is kept
)

// purgeExpired removes some expired tokens and email codes, as new ones are written: anyone can have
// rows of both made (a failed passkey sign-in stores its spent challenge), and an expired one is
// never read again. Best-effort: a failure leaves the rows for the next run.
func (s *Store) purgeExpired() {
	now := time.Now()
	s.purgeMu.Lock()
	due := now.Sub(s.purgedAt) >= purgeEvery
	if due {
		s.purgedAt = now
	}
	s.purgeMu.Unlock()
	if !due {
		return
	}
	for _, m := range []any{&AuthToken{}, &EmailOTP{}} {
		var ids []uint
		if s.db.Model(m).Where("expires_at < ?", now.Add(-purgeAfter)).Limit(purgeBatch).Pluck("id", &ids).Error == nil && len(ids) > 0 {
			_ = s.db.Where("id IN ?", ids).Delete(m).Error
		}
	}
}

// ConsumeToken redeems a single-use token: it refuses an unknown, consumed or expired one, and
// stamps ConsumedAt. The redemption is one conditional statement (consumed_at is set only while it is
// still empty), so of requests racing on one token exactly one succeeds, whatever the database's
// transactions do.
func (s *Store) ConsumeToken(purpose string, tokenHash []byte) (*authx.TokenClaim, error) {
	var t AuthToken
	err := s.db.Where("purpose = ? AND token_hash = ?", purpose, tokenHash).First(&t).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, authx.ErrTokenInvalid
	}
	if err != nil {
		return nil, err
	}
	if t.ConsumedAt != nil || time.Now().After(t.ExpiresAt) {
		return nil, authx.ErrTokenInvalid
	}
	res := s.db.Model(&AuthToken{}).Where("id = ? AND consumed_at IS NULL", t.ID).Update("consumed_at", time.Now())
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected != 1 {
		return nil, authx.ErrTokenInvalid
	}
	return &authx.TokenClaim{UserID: userIDStr(t.UserID), Email: t.Email}, nil
}

func (s *Store) SetEmail(userID, newEmail string) error {
	n, ok := parseID(userID)
	if !ok {
		return authx.ErrNoUser
	}
	newEmail = normalizeEmail(newEmail)
	// Uphold one-user-per-email (the unique index is the backstop; this gives a clean typed error).
	var other User
	err := s.db.Where("email = ? AND id <> ?", newEmail, n).First(&other).Error
	if err == nil {
		return authx.ErrEmailConflict
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	return s.db.Model(&User{}).Where("id = ?", n).
		Updates(map[string]any{"email": newEmail, "email_verified": true}).Error
}

// DeleteUser hard-deletes the user + everything keyed to it, deletes its email OTPs, and anonymizes
// its retained audit rows (GDPR erasure of PII while keeping the forensic count). Idempotent.
func (s *Store) DeleteUser(userID string) error {
	n, ok := parseID(userID)
	if !ok {
		return nil // idempotent: an ID that can't exist is already gone
	}
	return s.db.Transaction(func(tx *gorm.DB) error {
		var u User
		if err := tx.First(&u, n).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}
			return err
		}
		if err := cascadeDeletes(tx, n); err != nil {
			return err
		}
		if u.Sub != "" { // the embedded OAuth provider's records are keyed by subject
			if err := deleteOAuthSubject(tx, u.Sub); err != nil {
				return err
			}
		}
		if u.Email != "" { // OTPs and org invites are keyed by email, not user_id
			if err := tx.Where("email = ?", u.Email).Delete(&EmailOTP{}).Error; err != nil {
				return err
			}
			// GDPR parity: pending org invites addressed to the erased user's email carry PII too.
			if err := tx.Where("email = ?", u.Email).Delete(&OrgInvite{}).Error; err != nil {
				return err
			}
		}
		// Tombstone (not delete) live sessions so IsRevoked keeps denying the deleted user on other
		// devices until the cookie expires; null the PII for GDPR erasure but retain the revoked marker.
		// Matched by id and by subject: an OIDC session records no user id.
		if err := tx.Model(&Session{}).Where("(user_id = ? OR sub = ?) AND revoked_at IS NULL", n, u.Sub).
			Updates(map[string]any{"revoked_at": time.Now(), "user_agent": "", "ip": ""}).Error; err != nil {
			return err
		}
		return tx.Model(&LoginAudit{}).Where("user_id = ?", n).
			Updates(map[string]any{"email": "", "ip": ""}).Error
	})
}

func (s *Store) RenamePasskey(userID, id, name string) error {
	uid, ok := parseID(userID)
	if !ok {
		return nil
	}
	kid, ok := parseID(id)
	if !ok {
		return nil
	}
	return s.db.Model(&WebauthnCredential{}).Where("id = ? AND user_id = ?", kid, uid).
		Update("name", name).Error
}

func (s *Store) UnlinkOAuth(userID, provider string) error {
	n, ok := parseID(userID)
	if !ok {
		return nil
	}
	return s.db.Where("user_id = ? AND provider = ?", n, provider).Delete(&OAuthIdentity{}).Error
}

func (s *Store) OAuthIdentities(userID string) ([]string, error) {
	n, ok := parseID(userID)
	if !ok {
		return []string{}, nil
	}
	var rows []OAuthIdentity
	if err := s.db.Where("user_id = ?", n).Order("provider").Find(&rows).Error; err != nil {
		return nil, err
	}
	// One entry per provider (parity with memory): UnlinkOAuth removes every identity of a provider at
	// once, so the last-sign-in-method guard must count providers, not identities.
	out := make([]string, 0, len(rows))
	for i := range rows {
		if len(out) == 0 || out[len(out)-1] != rows[i].Provider {
			out = append(out, rows[i].Provider)
		}
	}
	return out, nil
}

func (s *Store) CreateEmailOTP(purpose, email string, codeHash []byte, expiresAt time.Time, maxAttempts int) error {
	email = normalizeEmail(email)
	now := time.Now()
	s.purgeExpired()
	// Replace any prior OTP for (purpose,email) with an explicit delete-then-insert rather than an
	// upsert, so "one live code per address, attempts reset" holds identically on every backend (a
	// composite-key ON CONFLICT does not resolve uniformly across drivers). The unique index remains
	// as a backstop against a concurrent double-insert.
	return s.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("purpose = ? AND email = ?", purpose, email).Delete(&EmailOTP{}).Error; err != nil {
			return err
		}
		return tx.Create(&EmailOTP{
			Purpose: purpose, Email: email, CodeHash: codeHash, MaxAttempts: maxAttempts, ExpiresAt: expiresAt, CreatedAt: now,
		}).Error
	})
}

// VerifyEmailOTP checks a code for (purpose,email): it rejects an expired or absent code, spends one
// attempt, compares in constant time, and consumes the code on success or once the attempts are used
// up, so a 6-digit code can be guessed at most maxAttempts times. The attempt is spent before the
// compare by one conditional statement (attempts goes up only while it is below max_attempts), and a
// right code is consumed by deleting its row, which only one request can do: both hold whatever the
// database's transactions do, for any number of requests at once.
func (s *Store) VerifyEmailOTP(purpose, email string, codeHash []byte) (*authx.TokenClaim, error) {
	email = normalizeEmail(email)
	var o EmailOTP
	err := s.db.Where("purpose = ? AND email = ?", purpose, email).First(&o).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, authx.ErrTokenInvalid
	}
	if err != nil {
		return nil, err
	}
	burn := func() error { return s.db.Where("id = ?", o.ID).Delete(&EmailOTP{}).Error }
	if time.Now().After(o.ExpiresAt) {
		if err := burn(); err != nil {
			return nil, err
		}
		return nil, authx.ErrTokenInvalid
	}
	res := s.db.Model(&EmailOTP{}).Where("id = ? AND attempts < max_attempts", o.ID).
		UpdateColumn("attempts", gorm.Expr("attempts + 1"))
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected != 1 { // the attempts are used up (or the code is gone)
		if err := burn(); err != nil {
			return nil, err
		}
		return nil, authx.ErrTokenInvalid
	}
	if subtle.ConstantTimeCompare(o.CodeHash, codeHash) == 1 {
		res := s.db.Where("id = ?", o.ID).Delete(&EmailOTP{})
		if res.Error != nil {
			return nil, res.Error
		}
		if res.RowsAffected != 1 { // another request consumed it first
			return nil, authx.ErrTokenInvalid
		}
		return &authx.TokenClaim{Email: o.Email}, nil
	}
	if o.Attempts+1 >= o.MaxAttempts { // this wrong guess used up the budget: burn the code
		if err := burn(); err != nil {
			return nil, err
		}
	}
	return nil, authx.ErrTokenInvalid
}

// PeekToken validates a token without consuming it (read-only): same not-found/consumed/expired rules
// as ConsumeToken, but leaves the row untouched so the caller can validate downstream input first.
func (s *Store) PeekToken(purpose string, tokenHash []byte) (*authx.TokenClaim, error) {
	var t AuthToken
	err := s.db.Where("purpose = ? AND token_hash = ?", purpose, tokenHash).First(&t).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, authx.ErrTokenInvalid
	}
	if err != nil {
		return nil, err
	}
	if t.ConsumedAt != nil || time.Now().After(t.ExpiresAt) {
		return nil, authx.ErrTokenInvalid
	}
	return &authx.TokenClaim{UserID: userIDStr(t.UserID), Email: t.Email}, nil
}

func (s *Store) RecordAudit(userID, email, ip, method, event string, success bool, detail string) {
	// "" (a failed login before user resolution) and any unparseable ID record no account linkage.
	n, _ := userPK(userID)
	_ = s.db.Create(&LoginAudit{
		UserID: n, Email: normalizeEmail(email), IP: ip, Method: method,
		Event: event, Success: success, Detail: detail, CreatedAt: time.Now(),
	}).Error
}

func (s *Store) RecentFailures(email string, since time.Time) (int, error) {
	var n int64
	err := s.db.Model(&LoginAudit{}).
		Where("email = ? AND success = ? AND created_at >= ?", normalizeEmail(email), false, since).
		Count(&n).Error
	return int(n), err
}

// RecentMethodFailures counts failed attempts of one method since a time: a user's, or with no userID
// an email address's (authx.FailureCounter).
func (s *Store) RecentMethodFailures(userID, email, method string, since time.Time) (int, error) {
	q := s.db.Model(&LoginAudit{}).Where("method = ? AND success = ? AND created_at >= ?", method, false, since)
	if userID != "" {
		pk, ok := userPK(userID)
		if !ok {
			return 0, nil
		}
		q = q.Where("user_id = ?", pk)
	} else {
		q = q.Where("email = ?", normalizeEmail(email))
	}
	var n int64
	err := q.Count(&n).Error
	return int(n), err
}

// --- reference Authorizer (the safe verified-email linking rule) ---

// Authorizer returns an authx.Authorizer that upserts the identity on each login with the
// safe account-linking rule. Wrap it if you need provisioning side effects (e.g. create a
// per-user workspace) — call this one first, then do your own work.
func (s *Store) Authorizer() authx.Authorizer { return &authorizer{s} }

type authorizer struct{ s *Store }

func (a *authorizer) Authorize(_ context.Context, id authx.Identity) (string, error) {
	email := id.Email
	if id.Local { // the stored address, read earlier: writing it back could undo an email change
		email = ""
	}
	_, err := a.s.UpsertUserOnLogin(id.Subject, email, id.Name, id.EmailVerified)
	return "", err
}

// UpsertUserOnLogin records/updates the identity. CRITICAL SAFETY RULE: when no row matches the
// subject but one exists for the email, it is adopted ONLY if that row is an operator-seeded
// "bootstrap:" placeholder or already EmailVerified. An unverified, non-bootstrap row is an
// unproven squatter (e.g. a password signup that never confirmed the address); adopting it would
// hand its credentials to whoever logs in next — account takeover. It returns ErrEmailConflict
// instead. `emailVerified` asserts the incoming login proved the address (OIDC/social/redeemed).
func (s *Store) UpsertUserOnLogin(sub, email, name string, emailVerified bool) (*authx.AuthUser, error) {
	return s.upsertUser(sub, email, name, emailVerified, false)
}

// upsertUser is UpsertUserOnLogin, and UpsertExternalUser when provisioned: a provisioning source
// (SCIM, LDAP) that moves an account to another address hands it to whoever holds that mailbox, so
// nothing that signs in comes along (resetSignIn).
func (s *Store) upsertUser(sub, email, name string, emailVerified, provisioned bool) (*authx.AuthUser, error) {
	email = normalizeEmail(email)
	var u User
	err := s.db.Where("sub = ?", sub).First(&u).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		var existing User
		// No address, no account to link: an empty email never matches another row.
		if e2 := s.db.Where("email = ? AND email <> ''", email).First(&existing).Error; e2 == nil {
			bootstrap := strings.HasPrefix(existing.Sub, "bootstrap:")
			if bootstrap || existing.EmailVerified {
				// Rebinding an existing (verified) row to a NEW subject is safe only when THIS login
				// proved the email — otherwise an unproven login (e.g. an IdP that permits unverified
				// email claims) could seize a verified account. Bootstrap placeholders are
				// operator-seeded and safe to claim on first login regardless.
				if !bootstrap && !emailVerified {
					return nil, authx.ErrEmailConflict
				}
				upd := map[string]any{"sub": sub, "last_login_at": time.Now()}
				if name != "" { // an identity that asserts no name leaves the stored one alone
					upd["name"] = name
				}
				if emailVerified {
					upd["email_verified"] = true
				}
				if err := s.db.Transaction(func(tx *gorm.DB) error {
					if bootstrap { // a placeholder's claimant gets no credential someone else put on it
						if err := tx.Where("user_id = ?", existing.ID).Delete(&PasswordCredential{}).Error; err != nil {
							return err
						}
					}
					if err := moveSubject(tx, existing.Sub, sub); err != nil {
						return err
					}
					// Only the columns this login sets, and only if the row is still the one read:
					// writing the whole stale row back could undo a concurrent ban, deletion or
					// rebind (and Save would re-insert a deleted row).
					res := tx.Model(&User{}).Where("id = ? AND sub = ?", existing.ID, existing.Sub).Updates(upd)
					if res.Error == nil && res.RowsAffected == 0 {
						return authx.ErrEmailConflict
					}
					return res.Error
				}); err != nil {
					return nil, err
				}
				return s.userRow(existing.ID)
			}
			// The existing row is an unverified, non-bootstrap squatter. If the INCOMING login
			// proved the email (OIDC/social/redeemed), reclaim the address: the squatter never
			// owned it, so we delete it (and its credentials) and provision a clean verified user.
			// If the incoming did NOT prove the email, refuse rather than risk a takeover.
			if !emailVerified {
				return nil, authx.ErrEmailConflict
			}
			// Reclaim atomically: delete the squatter AND create the clean user in one transaction,
			// so a crash between the two can't leave the email owned by nobody (and thus unusable).
			u = User{Sub: sub, Email: email, Name: name, EmailVerified: emailVerified, CreatedAt: time.Now(), LastLoginAt: time.Now()}
			if err := s.db.Transaction(func(tx *gorm.DB) error {
				// As DeleteUser does: an unverified account can still have sessions (signed in before a
				// provisioning source moved it here) and OAuth grants; they don't outlive it.
				if derr := revokeUserSessions(tx, existing.ID); derr != nil {
					return derr
				}
				if derr := deleteOAuthSubject(tx, existing.Sub); derr != nil {
					return derr
				}
				if derr := cascadeDeletes(tx, existing.ID); derr != nil {
					return derr
				}
				return tx.Create(&u).Error
			}); err != nil {
				return nil, err
			}
			return toAuthUser(&u), nil
		}
		u = User{Sub: sub, Email: email, Name: name, EmailVerified: emailVerified, CreatedAt: time.Now(), LastLoginAt: time.Now()}
		if err := s.db.Create(&u).Error; err != nil {
			return nil, err
		}
		return toAuthUser(&u), nil
	}
	if err != nil {
		return nil, err
	}
	// Moving this row onto an email another row already owns must return the typed ErrEmailConflict
	// (parity with the in-memory store), not a raw driver unique-constraint error — the unique index is
	// only the fail-closed backstop.
	upd := map[string]any{"last_login_at": time.Now()}
	if name != "" { // an identity that asserts no name (Apple after its first sign-in) leaves the stored one alone
		upd["name"] = name
	}
	moved := false
	switch {
	case email == "": // an identity that asserts no address leaves the stored one alone
	case email != normalizeEmail(u.Email):
		moved = provisioned
		var other User
		if e2 := s.db.Where("email = ? AND id <> ?", email, u.ID).First(&other).Error; e2 == nil {
			return nil, authx.ErrEmailConflict
		} else if !errors.Is(e2, gorm.ErrRecordNotFound) {
			return nil, e2
		}
		// A new address is exactly as verified as this assertion proves — verification of the old
		// one doesn't carry over.
		upd["email"], upd["email_verified"] = email, emailVerified
	case emailVerified:
		upd["email_verified"] = true
	}
	if err := s.db.Transaction(func(tx *gorm.DB) error {
		if moved {
			if err := resetSignIn(tx, u.ID, sub); err != nil {
				return err
			}
		}
		// Only the columns this login sets (see the rebind above): no stale write-back, no re-insert.
		res := tx.Model(&User{}).Where("id = ? AND sub = ?", u.ID, sub).Updates(upd)
		if res.Error == nil && res.RowsAffected == 0 {
			return authx.ErrNoUser
		}
		return res.Error
	}); err != nil {
		return nil, err
	}
	return s.userRow(u.ID)
}

// resetSignIn removes everything that signs in to user id (subject sub) and ends what is signed in:
// the password, passkeys, linked identities, second factor, pending tokens, sessions, and the OAuth
// provider's grants. The account itself — its memberships, its id — stays. For an account a
// provisioning source moved to another address: whoever holds the new mailbox proves it and starts
// clean, and whoever held the account before keeps no way back in.
func resetSignIn(tx *gorm.DB, id uint, sub string) error {
	for _, m := range []any{&PasswordCredential{}, &WebauthnCredential{}, &OAuthIdentity{}, &AuthToken{}, &TOTPCredential{}, &RecoveryCode{}} {
		if err := tx.Where("user_id = ?", id).Delete(m).Error; err != nil {
			return err
		}
	}
	if err := revokeUserSessions(tx, id); err != nil {
		return err
	}
	return deleteOAuthSubject(tx, sub)
}

// moveSubject re-keys a user's sessions and OAuth provider records from an old subject to the new
// one their account was rebound to, so revoking or listing by the account's subject still finds them.
func moveSubject(tx *gorm.DB, from, to string) error {
	if from == "" || from == to {
		return nil
	}
	for _, m := range []any{&Session{}, &OAuthGrant{}, &OAuthAccessToken{}, &OAuthRefreshToken{}, &OAuthAuthRequest{}} {
		col := "subject"
		if _, ok := m.(*Session); ok {
			col = "sub"
		}
		if err := tx.Model(m).Where(col+" = ?", from).Update(col, to).Error; err != nil {
			return err
		}
	}
	return nil
}

// revokeUserSessions tombstones every session of user n — recorded under their id, or under their
// subject (an OIDC session records no id).
func revokeUserSessions(tx *gorm.DB, n uint) error {
	var u User
	if err := tx.Select("sub").First(&u, n).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		return err
	}
	return tx.Model(&Session{}).Where("(user_id = ? OR sub = ?) AND revoked_at IS NULL", n, u.Sub).
		Update("revoked_at", time.Now()).Error
}

// userRow re-reads a user after an update.
func (s *Store) userRow(id uint) (*authx.AuthUser, error) {
	var u User
	if err := s.db.First(&u, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, authx.ErrNoUser
		}
		return nil, err
	}
	return toAuthUser(&u), nil
}

// cascadeDeletes removes a user + everything keyed to it (credentials, tokens, OAuth links, group
// memberships) on the given tx handle — no transaction of its own, so DeleteUser and the squatter
// reclaim compose it atomically. LoginAudit rows are deliberately NOT deleted — the forensic trail
// is kept, and orphaned audit rows grant no access (they can't resolve to a login).
func cascadeDeletes(tx *gorm.DB, id uint) error {
	// NOTE: Session rows are intentionally NOT deleted here. Deleting them would make IsRevoked (an
	// absent SID reads as "not revoked") silently re-admit a hard-deleted user on their other devices.
	// DeleteUser and the squatter reclaim tombstone the sessions as revoked instead, before calling this.
	for _, m := range []any{&PasswordCredential{}, &WebauthnCredential{}, &OAuthIdentity{}, &AuthToken{}, &GroupMembership{}, &OrgMembership{}, &TOTPCredential{}, &RecoveryCode{}} {
		if err := tx.Where("user_id = ?", id).Delete(m).Error; err != nil {
			return err
		}
	}
	return tx.Delete(&User{}, id).Error
}
