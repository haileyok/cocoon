// Package ipfscompat converts between atmos CIDs and go-cid. Since the
// firehose moved to atmos types, the server binary uses it only where
// lexdata accepts a go-cid value a caller may still put in a map; the rest of
// its callers are the indigo-oracle tests in internal/atmoscompat and legacyrepo.
package ipfscompat

import (
	"fmt"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/ipfs/go-cid"
	"github.com/jcalabro/atmos/cbor"
)

// ToIPFS converts an atmos CID to a go-cid. An undefined CID becomes cid.Undef.
func ToIPFS(c cbor.CID) cid.Cid {
	if !c.Defined() {
		return cid.Undef
	}
	out, err := cid.Cast(c.Bytes())
	if err != nil {
		// Every defined atmos CID is a valid CIDv1.
		panic(fmt.Sprintf("ipfscompat: atmos CID %s rejected by go-cid: %v", c, err))
	}
	return out
}

// FromIPFS converts a go-cid to an atmos CID. It fails for CIDs atmos cannot
// represent. cid.Undef becomes the zero (undefined) atmos CID.
func FromIPFS(c cid.Cid) (cbor.CID, error) {
	if !c.Defined() {
		return cbor.CID{}, nil
	}
	return cbor.ParseCIDBytes(c.Bytes())
}

// ToIPFSAll converts a slice with ToIPFS.
func ToIPFSAll(cs []cbor.CID) []cid.Cid {
	out := make([]cid.Cid, len(cs))
	for i, c := range cs {
		out[i] = ToIPFS(c)
	}
	return out
}

// KeyToIPFS converts a blob-accounting key, which may be a CID atmos cannot
// represent, to a go-cid. Keys come only from parsed CIDs, so this cannot
// fail.
func KeyToIPFS(k cidutil.Key) cid.Cid {
	out, err := cid.Cast(k.Bytes())
	if err != nil {
		panic(fmt.Sprintf("ipfscompat: blob key %s rejected by go-cid: %v", k, err))
	}
	return out
}
