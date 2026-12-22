package gormstore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// sealedTOTP starts a sealed TOTP secret: the prefix, the key's id and ":", then base64 of the GCM
// nonce and the sealed secret. A base32 secret has no ":", so the two can't be confused.
const sealedTOTP = "authx-totp-v1:"

// ErrTOTPKey: a TOTP secret in the database is sealed with a key this store wasn't given.
var ErrTOTPKey = errors.New("gormstore: a TOTP secret is sealed with a key that was not given (see WithTOTPKey)")

type totpKey struct {
	id  string // names the key in what it sealed; derived from it, tells nothing about it
	gcm cipher.AEAD
}

// totpKeys are the keys that open secrets; the first one seals. Empty: secrets are stored as given.
type totpKeys []totpKey

// WithTOTPKey encrypts the users' TOTP secrets in the database (AES-256-GCM, each bound to its user)
// with a key derived from key, which must be at least 32 random bytes kept outside the database.
// Without it a copy of the database is enough to make every user's codes.
//
// New seals the secrets already stored. To change the key, pass the new one first and the old one as
// previous: New seals everything again with the new key, after which the old one can go. New fails with
// ErrTOTPKey when a secret is sealed with a key it wasn't given — also when the option is left out
// later. Give the option to every replica at once: one without it can't read sealed secrets, and its
// users with TOTP can't sign in there.
func WithTOTPKey(key []byte, previous ...[]byte) Option {
	return func(s *Store) error {
		s.totp = nil
		for _, k := range append([][]byte{key}, previous...) {
			if len(k) < 32 {
				return errors.New("gormstore: a TOTP key must be at least 32 bytes")
			}
			id, err := hkdf.Key(sha256.New, k, nil, "go-auth-x gormstore totp key id", 8)
			if err != nil {
				return err
			}
			dk, err := hkdf.Key(sha256.New, k, nil, "go-auth-x gormstore totp secrets", 32)
			if err != nil {
				return err
			}
			block, err := aes.NewCipher(dk)
			if err != nil {
				return err
			}
			gcm, err := cipher.NewGCM(block)
			if err != nil {
				return err
			}
			s.totp = append(s.totp, totpKey{hex.EncodeToString(id), gcm})
		}
		return nil
	}
}

func totpAAD(userID uint) []byte { return fmt.Appendf(nil, "user:%d", userID) }

func (ks totpKeys) seal(userID uint, secret string) (string, error) {
	if len(ks) == 0 {
		return secret, nil
	}
	nonce := make([]byte, ks[0].gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := ks[0].gcm.Seal(nonce, nonce, []byte(secret), totpAAD(userID))
	return sealedTOTP + ks[0].id + ":" + base64.RawStdEncoding.EncodeToString(sealed), nil
}

// open returns a stored secret. One stored in the clear is returned as it is, key or no key: a
// replica not yet restarted with the key may just have written it, and refusing it would protect
// nothing — whoever can write the row can as well delete it.
func (ks totpKeys) open(userID uint, stored string) (string, error) {
	rest, ok := strings.CutPrefix(stored, sealedTOTP)
	if !ok {
		return stored, nil
	}
	id, enc, _ := strings.Cut(rest, ":")
	for _, k := range ks {
		if k.id != id {
			continue
		}
		raw, err := base64.RawStdEncoding.DecodeString(enc)
		if err != nil || len(raw) < k.gcm.NonceSize() {
			return "", errors.New("gormstore: malformed sealed TOTP secret")
		}
		n := k.gcm.NonceSize()
		secret, err := k.gcm.Open(nil, raw[:n], raw[n:], totpAAD(userID))
		if err != nil {
			return "", errors.New("gormstore: a sealed TOTP secret does not open")
		}
		return string(secret), nil
	}
	return "", ErrTOTPKey
}

// sealTOTPSecrets seals, with the current key, the secrets stored in the clear or under a previous
// key, and fails when one is sealed with a key the store doesn't have.
func (s *Store) sealTOTPSecrets() error {
	q := s.db.Model(&TOTPCredential{})
	if len(s.totp) == 0 {
		q = q.Where("secret LIKE ?", sealedTOTP+"%") // none may be sealed
	} else {
		q = q.Where("secret NOT LIKE ?", sealedTOTP+s.totp[0].id+":%")
	}
	var rows []TOTPCredential
	if err := q.Find(&rows).Error; err != nil {
		return err
	}
	for _, r := range rows {
		secret, err := s.totp.open(r.UserID, r.Secret)
		if err != nil {
			return fmt.Errorf("user %d: %w", r.UserID, err)
		}
		sealed, err := s.totp.seal(r.UserID, secret)
		if err != nil {
			return err
		}
		// Only over what was read: the user may enrol again meanwhile, through another replica.
		if err := s.db.Model(&TOTPCredential{}).Where("user_id = ? AND secret = ?", r.UserID, r.Secret).
			Update("secret", sealed).Error; err != nil {
			return err
		}
	}
	return nil
}
