package atmoscompat

import (
	"encoding/base64"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/haileyok/cocoon/plc"
	acrypto "github.com/jcalabro/atmos/crypto"
)

// TestPLCGenesisOpVerifiesWithIndigo checks that a genesis PLC operation
// signed by cocoon's (now atmos-backed) plc client carries the same did:key
// strings indigo derives for those keys, and a signature indigo's strict
// (low-S) verifier accepts over the unsigned op bytes. This is what
// plc.directory checks, so a regression here would mint unusable DIDs.
func TestPLCGenesisOpVerifiesWithIndigo(t *testing.T) {
	for i := range trials(200, testing.Short()) {
		rot, err := atcrypto.GeneratePrivateKeyK256()
		if err != nil {
			t.Fatal(err)
		}
		sig, err := atcrypto.GeneratePrivateKeyK256()
		if err != nil {
			t.Fatal(err)
		}
		c, err := plc.NewClient(&plc.ClientArgs{RotationKey: rot.Bytes(), PdsHostname: "pds.example.com"})
		if err != nil {
			t.Fatal(err)
		}
		asig, err := acrypto.ParsePrivateK256(sig.Bytes())
		if err != nil {
			t.Fatal(err)
		}

		did, op, err := c.CreateDID(asig, "", "", "alice.example.com")
		if err != nil {
			t.Fatal(err)
		}
		if did == "" {
			t.Fatal("empty did")
		}

		rotPub, _ := rot.PublicKey()
		sigPub, _ := sig.PublicKey()
		if len(op.RotationKeys) != 1 || op.RotationKeys[0] != rotPub.DIDKey() {
			t.Fatalf("trial %d: rotation keys %v, indigo %s", i, op.RotationKeys, rotPub.DIDKey())
		}
		if got := op.VerificationMethods["atproto"]; got != sigPub.DIDKey() {
			t.Fatalf("trial %d: atproto key %s, indigo %s", i, got, sigPub.DIDKey())
		}

		raw, err := base64.RawURLEncoding.DecodeString(op.Sig)
		if err != nil {
			t.Fatal(err)
		}
		unsigned := *op
		unsigned.Sig = ""
		b, err := unsigned.MarshalCBOR()
		if err != nil {
			t.Fatal(err)
		}
		if err := rotPub.HashAndVerify(b, raw); err != nil {
			t.Fatalf("trial %d: indigo rejects atmos-signed op: %v", i, err)
		}
		// Negative control: the signing key is not a rotation key, so its
		// public key must not verify the op.
		if err := sigPub.HashAndVerify(b, raw); err == nil {
			t.Fatalf("trial %d: wrong key verified", i)
		}
	}
}
