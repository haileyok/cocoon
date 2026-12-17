package password

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func mustHash(t *testing.T, p string) string {
	t.Helper()
	h, err := hash(p, bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash of %d bytes: %v", len(p), err)
	}
	return h
}

// What people's passwords are stored with, as before this package.
func TestHashCost(t *testing.T) {
	h, err := Hash("hunter2")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := bcrypt.Cost([]byte(h)); err != nil || got != 10 {
		t.Fatalf("cost %d, %v, want 10", got, err)
	}
}

func TestHashesMadeBeforeThisPackageStillMatch(t *testing.T) {
	for _, p := range []string{"hunter2", "", "pässwörd", strings.Repeat("x", 72)} {
		old, err := bcrypt.GenerateFromPassword([]byte(p), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		if !Matches(string(old), p) {
			t.Errorf("a plain bcrypt hash of %q no longer matches", p)
		}
		if Matches(string(old), p+"!") {
			t.Errorf("%q matches the hash of %q", p+"!", p)
		}
	}
}

// bcrypt compares only 72 bytes, so two passwords that agree in those were the
// same password.
func TestEveryByteCounts(t *testing.T) {
	for _, n := range []int{1, 71, 72, 73, 74, 128, 144, 255, 256} {
		p := strings.Repeat("p", n)
		h := mustHash(t, p)
		if !Matches(h, p) {
			t.Errorf("%d bytes: the password does not match its own hash", n)
		}
		for name, other := range map[string]string{
			"one byte more":          p + "p",
			"one byte less":          p[:n-1],
			"the last byte changed":  p[:n-1] + "q",
			"its first 72 bytes":     p[:min(n, 72)] + strings.Repeat("z", max(0, n-72)),
			"its digest":             string(digest(p)),
			"nothing":                "",
			"far too long to be one": strings.Repeat("p", 100_000),
		} {
			if other != p && Matches(h, other) {
				t.Errorf("%d bytes: %s is accepted as the password", n, name)
			}
		}
	}
}

func TestShortPasswordsKeepThePlainFormat(t *testing.T) {
	if h := mustHash(t, strings.Repeat("x", 72)); bcrypt.CompareHashAndPassword([]byte(h), []byte(strings.Repeat("x", 72))) != nil {
		t.Errorf("a 72-byte password is stored as %q, which an older cocoon cannot check", h)
	}
}

func TestLengthIsCountedAsTheReferenceDoes(t *testing.T) {
	for p, want := range map[string]int{"abc": 3, "é": 1, "😀": 2, "\xff": 1} {
		if got := Length(p); got != want {
			t.Errorf("Length(%q) = %d, want %d", p, got, want)
		}
	}
	// 256 UTF-16 units of three bytes each, the longest there can be.
	mustHash(t, strings.Repeat("語", 256))
	for _, p := range []string{strings.Repeat("x", 257), strings.Repeat("😀", 129)} {
		if _, err := Hash(p); !errors.Is(err, ErrTooLong) {
			t.Errorf("Hash of a password of length %d: %v, want ErrTooLong", Length(p), err)
		}
	}
}

func TestNotAHash(t *testing.T) {
	for _, stored := range []string{"", "x", longPrefix, longPrefix + "x", "$2a$10$short"} {
		for _, p := range []string{"", "x", strings.Repeat("x", 100)} {
			if Matches(stored, p) {
				t.Errorf("Matches(%q, %d bytes) = true", stored, len(p))
			}
		}
	}
}
