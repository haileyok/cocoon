package scopes

import (
	"context"

	"github.com/haileyok/cocoon/identity"
	"github.com/jcalabro/atmos"
)

// mockDirectory serves fixed identities; an unknown DID is not found.
type mockDirectory map[atmos.DID]*identity.AtprotoIdentity

func (m mockDirectory) LookupDID(_ context.Context, did atmos.DID) (*identity.AtprotoIdentity, error) {
	if ident, ok := m[did]; ok {
		return ident, nil
	}
	return nil, ErrDIDNotFound
}
