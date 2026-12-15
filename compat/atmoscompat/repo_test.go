package atmoscompat

import (
	"bytes"
	"context"
	"fmt"
	"math/rand"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	irepo "github.com/bluesky-social/indigo/atproto/repo"
	imst "github.com/bluesky-social/indigo/atproto/repo/mst"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	ds "github.com/ipfs/go-datastore"
	dssync "github.com/ipfs/go-datastore/sync"
	blockstore "github.com/ipfs/go-ipfs-blockstore"
	acbor "github.com/jcalabro/atmos/cbor"
	acrypto "github.com/jcalabro/atmos/crypto"
	amst "github.com/jcalabro/atmos/mst"
	arepo "github.com/jcalabro/atmos/repo"
)

// The same inserts and removes give the same MST root in both libraries, the
// node blocks are byte-identical, and atmos loads trees indigo wrote.
func TestMSTRootParity(t *testing.T) {
	ctx := context.Background()
	r := rand.New(rand.NewSource(1))
	for trial := range trials(200, testing.Short()) {
		it := imst.NewEmptyTree()
		at := amst.NewTree(amst.NewMemBlockStore())
		keys := map[string]acbor.CID{}
		var order []string
		for i := range 1 + r.Intn(400) {
			k := "app.bsky.feed.post/" + syntax.NewTIDFromInteger(uint64(r.Int63())).String()
			v := dagCID([]byte(k + fmt.Sprint(i)))
			if _, err := it.Insert([]byte(k), v); err != nil {
				t.Fatal(err)
			}
			if err := at.Insert(k, toA(v)); err != nil {
				t.Fatal(err)
			}
			if _, dup := keys[k]; !dup {
				order = append(order, k)
			}
			keys[k] = toA(v)
		}
		for _, k := range order {
			if r.Intn(3) == 0 {
				if _, err := it.Remove([]byte(k)); err != nil {
					t.Fatal(err)
				}
				if err := at.Remove(k); err != nil {
					t.Fatal(err)
				}
				delete(keys, k)
			}
		}
		// WriteDiffBlocks must run before RootCID: RootCID clears indigo's dirty flags.
		bs := blockstore.NewBlockstore(dssync.MutexWrap(ds.NewMapDatastore()))
		ir, err := it.WriteDiffBlocks(ctx, bs)
		if err != nil {
			t.Fatal(err)
		}
		ar, err := at.RootCID()
		if err != nil {
			t.Fatal(err)
		}
		if ir.String() != ar.String() {
			t.Fatalf("trial %d: root indigo=%s atmos=%s", trial, ir, ar)
		}

		// atmos walks the tree from indigo's blocks and sees every key.
		ms := amst.NewMemBlockStore()
		ch, err := bs.AllKeysChan(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for c := range ch {
			b, err := bs.Get(ctx, c)
			if err != nil {
				t.Fatal(err)
			}
			if err := ms.PutBlock(toA(cid.NewCidV1(cid.DagCBOR, c.Hash())), b.RawData()); err != nil {
				t.Fatal(err)
			}
		}
		walked := map[string]acbor.CID{}
		if err := amst.LoadTree(ms, toA(*ir)).Walk(func(k string, v acbor.CID) error {
			walked[k] = v
			return nil
		}); err != nil {
			t.Fatalf("trial %d: atmos cannot walk indigo tree: %v", trial, err)
		}
		if len(walked) != len(keys) {
			t.Fatalf("trial %d: atmos walked %d keys, want %d", trial, len(walked), len(keys))
		}
		for k, v := range keys {
			if got, ok := walked[k]; !ok || !got.Equal(v) {
				t.Fatalf("trial %d: key %s walked as %v (present %v), want %v", trial, k, got, ok, v)
			}
		}

		// atmos writes exactly indigo's node blocks, byte for byte.
		ams := amst.NewMemBlockStore()
		if _, err := at.WriteBlocks(ams); err != nil {
			t.Fatal(err)
		}
		atmosBlocks := 0
		for c, b := range ams.All() {
			atmosBlocks++
			ib, err := bs.Get(ctx, toI(c))
			if err != nil {
				t.Fatalf("trial %d: atmos block %s missing from indigo store", trial, c)
			}
			if !bytes.Equal(ib.RawData(), b) {
				t.Fatalf("trial %d: block %s bytes differ", trial, c)
			}
		}
		indigoBlocks := 0
		ich, err := bs.AllKeysChan(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for range ich {
			indigoBlocks++
		}
		if atmosBlocks != indigoBlocks {
			t.Fatalf("trial %d: atmos wrote %d blocks, indigo %d", trial, atmosBlocks, indigoBlocks)
		}
	}
}

// Stored private keys parse in atmos, give the same did:key, and signatures
// verify in both directions.
func TestKeyParity(t *testing.T) {
	msg := []byte("hello atproto")
	t.Run("k256", func(t *testing.T) {
		k, err := atcrypto.GeneratePrivateKeyK256()
		if err != nil {
			t.Fatal(err)
		}
		ak, err := acrypto.ParsePrivateK256(k.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		checkKeyPair(t, k, ak, msg)
	})
	t.Run("p256", func(t *testing.T) {
		k, err := atcrypto.GeneratePrivateKeyP256()
		if err != nil {
			t.Fatal(err)
		}
		ak, err := acrypto.ParsePrivateP256(k.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		checkKeyPair(t, k, ak, msg)
	})
}

func checkKeyPair(t *testing.T, k atcrypto.PrivateKey, ak acrypto.PrivateKey, msg []byte) {
	t.Helper()
	ipub, err := k.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if ipub.DIDKey() != ak.PublicKey().DIDKey() {
		t.Fatalf("did:key indigo=%s atmos=%s", ipub.DIDKey(), ak.PublicKey().DIDKey())
	}
	asig, err := ak.HashAndSign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := ipub.HashAndVerify(msg, asig); err != nil {
		t.Fatalf("indigo rejects atmos signature: %v", err)
	}
	isig, err := k.HashAndSign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := ak.PublicKey().HashAndVerify(msg, isig); err != nil {
		t.Fatalf("atmos rejects indigo signature: %v", err)
	}
}

// Commit objects encode identically, signed and unsigned, and an atmos
// signature verifies in indigo.
func TestCommitParity(t *testing.T) {
	k, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	ak, err := acrypto.ParsePrivateK256(k.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	data := dagCID([]byte("root"))
	ic := irepo.Commit{DID: "did:plc:abc", Version: 3, Data: data, Rev: "3l3qo2vutsw2b"}
	ac := arepo.Commit{DID: "did:plc:abc", Version: 3, Data: toA(data), Rev: "3l3qo2vutsw2b"}
	iu, err := ic.UnsignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	au, err := ac.UnsignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(iu, au) {
		t.Fatalf("unsigned commit bytes differ\n indigo=%x\n atmos =%x", iu, au)
	}
	if err := ac.Sign(ak); err != nil {
		t.Fatal(err)
	}
	ic.Sig = ac.Sig
	ipub, err := k.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := ic.VerifySignature(ipub); err != nil {
		t.Fatalf("indigo rejects atmos-signed commit: %v", err)
	}
	ab, err := ac.EncodeCBOR()
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := ic.MarshalCBOR(&buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), ab) {
		t.Fatalf("signed commit bytes differ\n indigo=%x\n atmos =%x", buf.Bytes(), ab)
	}
}
