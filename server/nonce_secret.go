package server

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/oauth/constants"
)

// nonceSecretPath is relative to the working directory.
const nonceSecretPath = "nonce.secret"

// loadNonceSecret returns the key that DPoP nonces are computed with, kept in
// a file so that nonces survive a restart. Nonces live for minutes and a
// client that has an old one is told the next, so a secret that can't be used
// is replaced, rather than keeping the server from starting.
func loadNonceSecret(path string, logger *slog.Logger) []byte {
	secret, err := os.ReadFile(path)
	if err == nil && len(secret) >= constants.NonceSecretByteLength {
		restrictNonceSecret(path, logger)
		return secret
	}

	created := helpers.RandomBytes(constants.NonceSecretByteLength)
	switch {
	case err == nil:
		// An empty or short key can be guessed, and so can the nonces.
		logger.Error("nonce secret is too short, replacing it", "path", path, "bytes", len(secret))
	case !errors.Is(err, fs.ErrNotExist):
		logger.Error("error reading nonce secret, using a new one until the next start", "path", path, "error", err)
		return created
	}
	if err := os.WriteFile(path, created, 0o600); err != nil {
		logger.Error("error writing new nonce secret", "path", path, "error", err)
		return created
	}
	restrictNonceSecret(path, logger)
	return created
}

// restrictNonceSecret takes other users' access to the file away. Earlier
// versions created it readable by everyone.
func restrictNonceSecret(path string, logger *slog.Logger) {
	info, err := os.Stat(path)
	if err == nil && info.Mode().Perm()&0o077 != 0 {
		err = os.Chmod(path, 0o600)
	}
	if err != nil {
		logger.Warn("could not restrict access to the nonce secret", "path", path, "error", err)
	}
}
