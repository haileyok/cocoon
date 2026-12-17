// Package password hashes and checks account passwords.
//
// A password of up to 72 bytes is stored as a plain bcrypt hash, as it always
// was, so every hash written before this package stays valid. bcrypt reads no
// more than 72 bytes: Go's refuses to hash a longer password, but compares one
// by its first 72 bytes without saying so. A longer password is therefore
// reduced to a keyed SHA-256 first, and its hash is stored with a prefix that
// says so. Nothing is ever compared by part of a password.
package password

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"unicode/utf16"

	"golang.org/x/crypto/bcrypt"
)

const (
	// MaxNewLength is the longest password that can be set, and MaxLength the
	// longest one worth checking, both counted as the reference counts them
	// (account-manager/helpers/scrypt.ts), in UTF-16 code units.
	MaxNewLength = 256
	MaxLength    = 512

	// bcryptMax is how much of a password bcrypt reads.
	bcryptMax = 72

	// longPrefix marks the bcrypt hash of a longer password's digest. bcrypt's
	// own hashes start with "$2".
	longPrefix = "$hmac-sha256$bcrypt"
)

// cost is bcrypt's. Only LowerCostInTests changes it.
var cost = 10

// LowerCostInTests makes hashing cheap for the rest of a test binary. Call it
// from an init function. Anywhere else than in a test binary it panics.
//
// Under the race detector one hash takes most of a second, and tests that make
// an account for every database statement spent nearly all their time on them.
func LowerCostInTests() {
	if !testing.Testing() {
		panic("password: LowerCostInTests outside a test")
	}
	cost = bcrypt.MinCost
}

// ErrTooLong is Hash's refusal of a password over MaxNewLength.
var ErrTooLong = errors.New("password too long")

// Length is a password's length as the reference counts it.
func Length(password string) int {
	n := 0
	for _, r := range password {
		n += utf16.RuneLen(r)
	}
	return n
}

// Hash returns what to store for a new password.
func Hash(password string) (string, error) { return hash(password, cost) }

func hash(password string, cost int) (string, error) {
	if Length(password) > MaxNewLength {
		return "", ErrTooLong
	}
	prefix, input := "", []byte(password)
	if len(input) > bcryptMax {
		prefix, input = longPrefix, digest(password)
	}
	h, err := bcrypt.GenerateFromPassword(input, cost)
	if err != nil {
		return "", err
	}
	return prefix + string(h), nil
}

// Matches reports whether password is the one stored was made from. A stored
// value that is no hash at all matches nothing.
func Matches(stored, password string) bool {
	if long, ok := strings.CutPrefix(stored, longPrefix); ok {
		return bcrypt.CompareHashAndPassword([]byte(long), digest(password)) == nil && len(password) > bcryptMax
	}
	// A plain hash was made from at most 72 bytes, so a longer password is
	// wrong. Compare anyway, so that it takes as long to say so.
	return bcrypt.CompareHashAndPassword([]byte(stored), []byte(password)) == nil && len(password) <= bcryptMax
}

// digest is 43 characters of base64, with none of the NUL bytes that some
// bcrypts stop at. The key keeps digests leaked by other systems from being
// tried here.
func digest(password string) []byte {
	mac := hmac.New(sha256.New, []byte("cocoon account password"))
	mac.Write([]byte(password))
	return []byte(base64.RawStdEncoding.EncodeToString(mac.Sum(nil)))
}
