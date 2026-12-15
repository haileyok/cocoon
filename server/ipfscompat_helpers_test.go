package server

import (
	"fmt"

	"github.com/ipfs/go-cid"
	"github.com/jcalabro/atmos/cbor"
)

// The indigo-oracle tests in this package convert between atmos CIDs and
// go-cid with these. They are copies of compat/ipfscompat, which the cocoon
// module cannot import.

// ipfscompatToIPFS converts an atmos CID to a go-cid. An undefined CID becomes
// cid.Undef.
func ipfscompatToIPFS(c cbor.CID) cid.Cid {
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

// ipfscompatFromIPFS converts a go-cid to an atmos CID. It fails for CIDs atmos
// cannot represent. cid.Undef becomes the zero (undefined) atmos CID.
func ipfscompatFromIPFS(c cid.Cid) (cbor.CID, error) {
	if !c.Defined() {
		return cbor.CID{}, nil
	}
	return cbor.ParseCIDBytes(c.Bytes())
}
