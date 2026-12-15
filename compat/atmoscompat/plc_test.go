package atmoscompat

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	cbg "github.com/whyrusleeping/cbor-gen"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/haileyok/cocoon/identity"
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

// TestPLCOperationCBORParity: plc.Operation.MarshalCBOR (now lexdata) writes
// the bytes the indigo atdata version wrote, so signatures and genesis DIDs
// are unchanged. Covers the optional fields (prev, sig), empty and multi-entry
// maps and lists, and non-ASCII strings.
func TestPLCOperationCBORParity(t *testing.T) {
	r := rand.New(rand.NewPCG(9, 10))
	strs := []string{"", "did:key:zQ3sh", "at://alice.example.com", "https://pds.example.com", "AtprotoPersonalDataServer", "é🙂", "#atproto", "atproto_pds", strings.Repeat("x", 300)}
	pick := func() string { return strs[r.IntN(len(strs))] + fmt.Sprint(r.IntN(3)) }
	for range trials(5000, testing.Short()) {
		op := &plc.Operation{
			Type:                []string{"plc_operation", "plc_tombstone", "create"}[r.IntN(3)],
			VerificationMethods: map[string]string{},
			Services:            map[string]identity.OperationService{},
		}
		for range r.IntN(4) {
			op.VerificationMethods[pick()] = pick()
		}
		for range r.IntN(5) {
			op.RotationKeys = append(op.RotationKeys, pick())
		}
		for range r.IntN(4) {
			op.AlsoKnownAs = append(op.AlsoKnownAs, pick())
		}
		for range r.IntN(3) {
			op.Services[pick()] = identity.OperationService{Type: pick(), Endpoint: pick()}
		}
		if r.IntN(2) == 0 {
			p := pick()
			op.Prev = &p
		}
		if r.IntN(2) == 0 {
			op.Sig = pick()
		}
		// Legacy and tombstone shapes leave maps and lists unset, which JSON
		// writes as null.
		if r.IntN(4) == 0 {
			op.VerificationMethods = nil
		}
		if r.IntN(4) == 0 {
			op.Services = nil
		}
		if r.IntN(4) == 0 {
			op.RotationKeys, op.AlsoKnownAs = nil, nil
		}
		got, err := op.MarshalCBOR()
		if err != nil {
			t.Fatal(err)
		}
		// The pre-Step-3 implementation, verbatim but for the package name.
		b, err := json.Marshal(op)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		want, err := atdata.MarshalCBOR(m)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("PLC op CBOR differs for %s\n got =%x\n want=%x", b, got, want)
		}
	}
	var nilOp *plc.Operation
	// A nil operation is DAG-CBOR null, as cbor-gen's CborNull was.
	if b, err := nilOp.MarshalCBOR(); err != nil || !bytes.Equal(b, cbg.CborNull) {
		t.Fatalf("nil op: %x %v", b, err)
	}
}
