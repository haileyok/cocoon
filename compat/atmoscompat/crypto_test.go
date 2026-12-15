package atmoscompat

import (
	"bytes"
	"crypto/elliptic"
	"math/big"
	"math/rand"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	acrypto "github.com/jcalabro/atmos/crypto"
)

var (
	p256Order = elliptic.P256().Params().N
	k256Order = func() *big.Int {
		n, _ := new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
		return n
	}()
)

// flipS turns a compact (r||s) signature into its high-S twin (n - s), which
// is equally valid ECDSA but rejected by atproto's strict low-S rule.
func flipS(sig []byte, n *big.Int) []byte {
	s := new(big.Int).SetBytes(sig[32:])
	hs := new(big.Int).Sub(n, s)
	out := make([]byte, 64)
	copy(out, sig[:32])
	hs.FillBytes(out[32:])
	return out
}

type verifier interface {
	HashAndVerify(content, sig []byte) error
	HashAndVerifyLenient(content, sig []byte) error
}

// Strict and lenient verification accept and reject the same signatures in
// both libraries, including the high-S signatures JWT validation tolerates.
func TestSignatureVerifyParity(t *testing.T) {
	msg := []byte("header.payload")
	for _, curve := range []string{"k256", "p256"} {
		t.Run(curve, func(t *testing.T) {
			for i := range trials(200, testing.Short()) {
				var ipub atcrypto.PublicKey
				var apub acrypto.PublicKey
				var sig []byte
				var n *big.Int
				var err error
				if curve == "k256" {
					k, _ := atcrypto.GeneratePrivateKeyK256()
					ipub, _ = k.PublicKey()
					ak, _ := acrypto.ParsePrivateK256(k.Bytes())
					apub = ak.PublicKey()
					n = k256Order
					// Alternate which library signs.
					if i%2 == 0 {
						sig, err = k.HashAndSign(msg)
					} else {
						sig, err = ak.HashAndSign(msg)
					}
				} else {
					k, _ := atcrypto.GeneratePrivateKeyP256()
					ipub, _ = k.PublicKey()
					ak, _ := acrypto.ParsePrivateP256(k.Bytes())
					apub = ak.PublicKey()
					n = p256Order
					if i%2 == 0 {
						sig, err = k.HashAndSign(msg)
					} else {
						sig, err = ak.HashAndSign(msg)
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				high := flipS(sig, n)
				corrupt := bytes.Clone(sig)
				corrupt[5] ^= 1
				cases := []struct {
					name            string
					sig             []byte
					strict, lenient bool
				}{
					{"low-s", sig, true, true},
					{"high-s", high, false, true},
					{"corrupt", corrupt, false, false},
					{"short", sig[:63], false, false},
					{"empty", nil, false, false},
				}
				for _, c := range cases {
					for name, v := range map[string]verifier{"indigo": ipub, "atmos": apub} {
						if got := v.HashAndVerify(msg, c.sig) == nil; got != c.strict {
							t.Fatalf("%s %s strict=%v want %v", name, c.name, got, c.strict)
						}
						if got := v.HashAndVerifyLenient(msg, c.sig) == nil; got != c.lenient {
							t.Fatalf("%s %s lenient=%v want %v", name, c.name, got, c.lenient)
						}
					}
				}
			}
		})
	}
}

// Public key strings (did:key and multibase) parse identically: same accept
// set, same curve, same canonical re-encoding.
func TestPublicKeyParseParity(t *testing.T) {
	var seeds []string
	for range 20 {
		k, _ := atcrypto.GeneratePrivateKeyK256()
		pk, _ := k.PublicKey()
		seeds = append(seeds, pk.DIDKey(), pk.Multibase())
		p, _ := atcrypto.GeneratePrivateKeyP256()
		pp, _ := p.PublicKey()
		seeds = append(seeds, pp.DIDKey(), pp.Multibase())
	}
	r := rand.New(rand.NewSource(3))
	inputs := append([]string{"", "did:key:", "did:key:z", "z", "did:web:x"}, seeds...)
	for _, s := range seeds {
		for range trials(100, testing.Short()) {
			inputs = append(inputs, mutate(r, s))
		}
		// Truncations and the bare multibase/did prefix swaps matter most.
		inputs = append(inputs, s[:len(s)-1], strings.TrimPrefix(s, "did:key:"), "did:key:"+s)
	}
	type parse struct {
		name   string
		indigo func(string) (atcrypto.PublicKey, error)
		atmos  func(string) (acrypto.PublicKey, error)
	}
	accepted := 0
	for _, p := range []parse{
		{"did:key", atcrypto.ParsePublicDIDKey, acrypto.ParsePublicDIDKey},
		{"multibase", atcrypto.ParsePublicMultibase, acrypto.ParsePublicMultibase},
	} {
		for _, in := range inputs {
			ik, ierr := p.indigo(in)
			ak, aerr := p.atmos(in)
			if (ierr == nil) != (aerr == nil) {
				t.Errorf("%s %q: indigo err=%v atmos err=%v", p.name, in, ierr, aerr)
				continue
			}
			if ierr != nil {
				continue
			}
			accepted++
			if ik.DIDKey() != ak.DIDKey() || ik.Multibase() != ak.Multibase() || !bytes.Equal(ik.Bytes(), ak.Bytes()) {
				t.Errorf("%s %q: re-encodes differently: indigo %s atmos %s", p.name, in, ik.DIDKey(), ak.DIDKey())
			}
		}
	}
	if accepted < len(seeds) {
		t.Fatalf("only %d inputs accepted; corpus did not exercise valid keys", accepted)
	}
}

// Stored private key bytes are accepted and rejected identically, including
// out-of-range scalars and wrong lengths.
func TestPrivateKeyParseParity(t *testing.T) {
	order := func(n *big.Int, delta int64) []byte {
		b := make([]byte, 32)
		new(big.Int).Add(n, big.NewInt(delta)).FillBytes(b)
		return b
	}
	r := rand.New(rand.NewSource(11))
	inputs := [][]byte{nil, make([]byte, 31), make([]byte, 32), make([]byte, 33), bytes.Repeat([]byte{0xff}, 32),
		order(k256Order, -1), order(k256Order, 0), order(k256Order, 1)[:32],
		order(p256Order, -1), order(p256Order, 0)}
	for range trials(500, testing.Short()) {
		b := make([]byte, 32)
		r.Read(b)
		inputs = append(inputs, b)
	}
	one := make([]byte, 32)
	one[31] = 1
	inputs = append(inputs, one)

	for _, in := range inputs {
		_, ik := atcrypto.ParsePrivateBytesK256(in)
		_, ak := acrypto.ParsePrivateK256(in)
		if (ik == nil) != (ak == nil) {
			t.Errorf("k256 %x: indigo err=%v atmos err=%v", in, ik, ak)
		}
		_, ip := atcrypto.ParsePrivateBytesP256(in)
		_, ap := acrypto.ParsePrivateP256(in)
		if (ip == nil) != (ap == nil) {
			t.Errorf("p256 %x: indigo err=%v atmos err=%v", in, ip, ap)
		}
	}
}
