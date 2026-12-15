package server

import (
	"github.com/jcalabro/atmos/cbor"
)

// repoRootCID parses a repos.root value. cocoon writes only CIDv1 dag-cbor
// commit CIDs there.
func repoRootCID(raw []byte) (cbor.CID, error) {
	return cbor.ParseCIDBytes(raw)
}
