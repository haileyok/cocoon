package server

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadNonceSecret(t *testing.T) {
	existing := bytes.Repeat([]byte("k"), 32)
	for _, tt := range []struct {
		name string
		file []byte // nil for none
		mode os.FileMode
		kept bool
	}{
		{"no file", nil, 0, false},
		{"written by an earlier version", existing, 0o644, true},
		{"private", existing, 0o600, true},
		{"read-only", existing, 0o400, true},
		{"longer", append([]byte("x"), existing...), 0o600, true},
		{"empty", []byte{}, 0o644, false},
		{"short", existing[:31], 0o644, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "nonce.secret")
			if tt.file != nil {
				if err := os.WriteFile(path, tt.file, tt.mode); err != nil {
					t.Fatal(err)
				}
			}
			secret := loadNonceSecret(path, slog.New(slog.DiscardHandler))
			if kept := bytes.Equal(secret, tt.file); kept != tt.kept {
				t.Errorf("kept the file's secret = %v, want %v", kept, tt.kept)
			}
			if len(secret) < 32 {
				t.Errorf("secret of %d bytes", len(secret))
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm()&0o077 != 0 {
				t.Errorf("mode %v, want no access for others", info.Mode().Perm())
			}
			if again := loadNonceSecret(path, slog.New(slog.DiscardHandler)); !bytes.Equal(again, secret) {
				t.Error("the next start has another secret")
			}
		})
	}
}

// A secret that can't be read is left alone, and the server still starts.
func TestLoadNonceSecretUnreadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nonce.secret")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if secret := loadNonceSecret(path, slog.New(slog.DiscardHandler)); len(secret) != 32 {
		t.Errorf("secret of %d bytes, want a new one", len(secret))
	}
	if info, err := os.Stat(path); err != nil || !info.IsDir() {
		t.Errorf("the path was replaced: %v %v", info, err)
	}
}
