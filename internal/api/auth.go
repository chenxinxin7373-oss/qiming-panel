package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// HashPassword hashes a password with bcrypt (architecture doc §8:
// argon2id / bcrypt — this skeleton uses bcrypt).
func HashPassword(password string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(h), nil
}

// CheckPassword verifies a password against a bcrypt hash.
func CheckPassword(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// NewSubscriptionToken generates a high-entropy subscription token and
// returns (plaintext, sha256-hex hash). Only the hash is ever stored;
// the plaintext is shown exactly once at creation time.
func NewSubscriptionToken() (plaintext, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	plaintext = hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(plaintext))
	return plaintext, hex.EncodeToString(sum[:]), nil
}

// HashToken hashes a presented subscription / agent token for lookup.
func HashToken(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

// NewSessionToken generates a random session token and returns the
// plaintext (the caller stores only its SHA-256 hash, via
// HashToken, in the sessions table — ADR-021).
func NewSessionToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// DefaultSessionTTL is the session lifetime when nothing configures
// one: 7 days (168 hours, the same default MiaomiaoWu X uses).
// QIMING_SESSION_TTL overrides it (a Go duration, e.g. "24h").
const DefaultSessionTTL = 7 * 24 * time.Hour
