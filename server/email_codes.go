package server

import "github.com/haileyok/cocoon/internal/helpers"

// newEmailCode makes up a code to mail, in the one form that the apps let
// people type: XXXXX-XXXXX in upper-case base32 (the reference's
// getRandomToken, which it upper-cases).
func newEmailCode() string {
	return helpers.RandomVarchar(5) + "-" + helpers.RandomVarchar(5)
}
