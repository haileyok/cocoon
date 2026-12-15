package atmoscompat

import (
	"github.com/ipfs/go-cid"
	acbor "github.com/jcalabro/atmos/cbor"
	"github.com/multiformats/go-multihash"
)

func rawCID(b []byte) cid.Cid {
	c, err := cid.NewPrefixV1(cid.Raw, multihash.SHA2_256).Sum(b)
	if err != nil {
		panic(err)
	}
	return c
}

func dagCID(b []byte) cid.Cid {
	c, err := cid.NewPrefixV1(cid.DagCBOR, multihash.SHA2_256).Sum(b)
	if err != nil {
		panic(err)
	}
	return c
}

// toA converts an indigo (go-cid) CID to atmos.
func toA(c cid.Cid) acbor.CID {
	a, err := acbor.ParseCIDBytes(c.Bytes())
	if err != nil {
		panic(err)
	}
	return a
}

// toI converts an atmos CID to go-cid.
func toI(c acbor.CID) cid.Cid {
	cc, err := cid.Cast(c.Bytes())
	if err != nil {
		panic(err)
	}
	return cc
}

// trials scales a randomized test's iteration count down under -short.
func trials(full int, short bool) int {
	if short {
		return max(full/10, 1)
	}
	return full
}
