package atmoscompat

// Step 7: cocoon's DID-document parsing (identity.ParseAtprotoIdentity and
// VerificationMethod.PublicKey) against indigo's identity.ParseIdentity and
// Identity.GetPublicKey, which service auth, handle updates and lexicon
// resolution used before.

import (
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	mrand "math/rand"
	"reflect"
	"testing"

	indigocrypto "github.com/bluesky-social/indigo/atproto/atcrypto"
	indigoid "github.com/bluesky-social/indigo/atproto/identity"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/haileyok/cocoon/identity"
	"github.com/mr-tron/base58"
)

type keyMaterial struct {
	name string
	text string
}

// keyCorpus returns multibase strings covering valid and broken keys in every
// encoding the parsers branch on.
func keyCorpus(t *testing.T) []keyMaterial {
	t.Helper()
	k, err := indigocrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := k.PublicKey()
	kpub := kp.(*indigocrypto.PublicKeyK256)
	p, err := indigocrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	pp, _ := p.PublicKey()
	ppub := pp.(*indigocrypto.PublicKeyP256)

	z := func(b []byte) string { return "z" + base58.Encode(b) }
	cat := func(parts ...[]byte) []byte {
		var out []byte
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	k256 := []byte{0xe7, 0x01}
	p256 := []byte{0x80, 0x24}
	kc, ku := kpub.Bytes(), kpub.UncompressedBytes()
	pc, pu := ppub.Bytes(), ppub.UncompressedBytes()
	hybrid := append([]byte{0x06 | (ku[64] & 1)}, ku[1:]...)
	pHybrid := append([]byte{0x06 | (pu[64] & 1)}, pu[1:]...)
	offCurve := append([]byte{}, pu...)
	offCurve[64] ^= 1
	kOffCurve := append([]byte{}, ku...)
	kOffCurve[64] ^= 1
	xTooBig := append([]byte{0x02}, elliptic.P256().Params().P.FillBytes(make([]byte, 32))...)
	random := make([]byte, 33)
	_, _ = rand.Read(random)

	corpus := []keyMaterial{
		{"k256 multikey", kp.Multibase()},
		{"p256 multikey", pp.Multibase()},
		{"k256 compressed", z(kc)},
		{"k256 uncompressed", z(ku)},
		{"k256 hybrid", z(hybrid)},
		{"k256 off curve", z(kOffCurve)},
		{"p256 compressed", z(pc)},
		{"p256 uncompressed", z(pu)},
		{"p256 hybrid", z(pHybrid)},
		{"p256 off curve", z(offCurve)},
		{"p256 x too big", z(xTooBig)},
		{"multikey k256 uncompressed", z(cat(k256, ku))},
		{"multikey p256 uncompressed", z(cat(p256, pu))},
		{"multikey p256 prefix k256 key", z(cat(p256, kc))},
		{"multikey k256 prefix p256 key", z(cat(k256, pc))},
		{"multikey prefix only", z(k256)},
		{"multikey prefix plus one", z(cat(k256, []byte{2}))},
		{"multikey short", z([]byte{0xe7})},
		{"multikey ed25519", z(cat([]byte{0xed, 0x01}, random[:32]))},
		{"multikey truncated", z(cat(k256, kc[:32]))},
		{"multikey extended", z(cat(k256, kc, []byte{0}))},
		{"identity point", z([]byte{0x00})},
		{"random 33", z(random)},
		{"empty", ""},
		{"z only", "z"},
		{"base58 invalid", "z0OIl"},
		{"base64 multibase", "m" + base58.Encode(cat(k256, kc))},
		{"did:key text", kp.DIDKey()},
		{"leading ones", "z11" + base58.Encode(cat(k256, kc))},
	}
	return corpus
}

var keyTypes = []string{"Multikey", "EcdsaSecp256k1VerificationKey2019", "EcdsaSecp256r1VerificationKey2019", "JsonWebKey2020", ""}

// Every key type parses every key encoding to the same key, or fails in both.
func TestIdentityKeyParsingMatchesIndigo(t *testing.T) {
	corpus := keyCorpus(t)
	accepted := map[string]bool{}
	for _, typ := range keyTypes {
		for _, km := range corpus {
			if compareKey(t, typ+"/"+km.name, typ, km.text) {
				accepted[typ+"/"+km.name] = true
			}
		}
	}
	// Controls: each supported encoding is accepted. (Other combinations can
	// be accepted by chance, by both: a random 33-byte string is a valid
	// compressed point about half the time.)
	for _, want := range []string{
		"Multikey/k256 multikey", "Multikey/p256 multikey",
		"EcdsaSecp256k1VerificationKey2019/k256 compressed",
		"EcdsaSecp256k1VerificationKey2019/k256 uncompressed",
		"EcdsaSecp256r1VerificationKey2019/p256 uncompressed",
	} {
		if !accepted[want] {
			t.Errorf("%s was not accepted", want)
		}
	}
	for _, reject := range []string{
		"EcdsaSecp256r1VerificationKey2019/p256 compressed",
		"Multikey/k256 compressed", "Multikey/did:key text",
		"JsonWebKey2020/k256 multikey",
	} {
		if accepted[reject] {
			t.Errorf("%s was accepted", reject)
		}
	}
}

// Random byte-level mutations of valid encodings.
func TestIdentityKeyParsingMutationsMatchIndigo(t *testing.T) {
	corpus := keyCorpus(t)
	rng := mrand.New(mrand.NewSource(7))
	accepted, rejected := 0, 0
	for i := 0; i < 20000; i++ {
		km := corpus[rng.Intn(13)] // the structurally interesting ones
		raw, err := base58.Decode(km.text[1:])
		if err != nil || len(raw) == 0 {
			continue
		}
		raw = append([]byte{}, raw...)
		switch rng.Intn(4) {
		case 0:
			raw[rng.Intn(len(raw))] ^= byte(1 << rng.Intn(8))
		case 1:
			raw = raw[:rng.Intn(len(raw))]
		case 2:
			raw = append(raw, byte(rng.Intn(256)))
		case 3:
			raw[rng.Intn(min(len(raw), 3))] = byte(rng.Intn(256))
		}
		typ := keyTypes[rng.Intn(3)]
		if compareKey(t, fmt.Sprintf("mutation %d", i), typ, "z"+base58.Encode(raw)) {
			accepted++
		} else {
			rejected++
		}
	}
	t.Logf("mutations: %d accepted, %d rejected by both", accepted, rejected)
	if accepted == 0 || rejected == 0 {
		t.Fatalf("mutation corpus is one-sided: %d accepted, %d rejected", accepted, rejected)
	}
}

func compareKey(t *testing.T, name, typ, text string) bool {
	t.Helper()
	iident := indigoid.Identity{Keys: map[string]indigoid.VerificationMethod{"atproto": {Type: typ, PublicKeyMultibase: text}}}
	ik, ierr := iident.PublicKey()
	ck, cerr := identity.VerificationMethod{Type: typ, PublicKeyMultibase: text}.PublicKey()
	if (ierr == nil) != (cerr == nil) {
		t.Errorf("%s: indigo err=%v, cocoon err=%v", name, ierr, cerr)
		return false
	}
	if ierr != nil {
		return false
	}
	if ik.DIDKey() != ck.DIDKey() {
		t.Errorf("%s: indigo key %s, cocoon key %s", name, ik.DIDKey(), ck.DIDKey())
	}
	return true
}

// Whole DID documents: which key and services are declared, and the handle.
func TestIdentityDocumentsMatchIndigo(t *testing.T) {
	corpus := keyCorpus(t)
	const did = "did:plc:ewvi7nxzyoun6zhxrhs64oiz"
	const other = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	ids := []string{"#atproto", did + "#atproto", "elsewhere#atproto", "atproto", "#atproto#x", "#Atproto", "", "#", "#atproto_label"}
	controllers := []string{did, other, "", "DID:plc:ewvi7nxzyoun6zhxrhs64oiz", did + " "}
	svcIDs := []string{"#atproto_pds", did + "#atproto_pds", "atproto_pds", "#atproto_pds#2", "#Atproto_pds"}
	endpoints := []string{"https://pds.example.com", "http://127.0.0.1:2583", "", "%zz", "https://[::1", "not a url"}
	akas := [][]string{
		nil,
		{"at://alice.example.com"},
		{"at://Alice.Example.COM"},
		{"at://", "at://bob.example.com"},
		{"at://not_a_handle", "at://bob.example.com"},
		{"https://alice.example.com", "at://carol.test"},
		{"at://handle.invalid"},
		{"at://alice.local"},
	}

	rng := mrand.New(mrand.NewSource(11))
	// Pick the common case half the time so enough documents have a key.
	pick := func(pool []string) string {
		if rng.Intn(2) == 0 {
			return pool[0]
		}
		return pool[rng.Intn(len(pool))]
	}
	withKey := 0
	for i := 0; i < 5000; i++ {
		var methods []map[string]string
		for n := rng.Intn(4); n > 0; n-- {
			methods = append(methods, map[string]string{
				"id":                 pick(ids),
				"type":               pick(keyTypes),
				"controller":         pick(controllers),
				"publicKeyMultibase": corpus[rng.Intn(2)*rng.Intn(len(corpus))].text,
			})
		}
		var services []map[string]string
		for n := rng.Intn(3); n > 0; n-- {
			services = append(services, map[string]string{
				"id":              svcIDs[rng.Intn(len(svcIDs))],
				"type":            []string{"AtprotoPersonalDataServer", "Other"}[rng.Intn(2)],
				"serviceEndpoint": endpoints[rng.Intn(len(endpoints))],
			})
		}
		doc, err := json.Marshal(map[string]any{
			"id":                 did,
			"alsoKnownAs":        akas[rng.Intn(len(akas))],
			"verificationMethod": methods,
			"service":            services,
		})
		if err != nil {
			t.Fatal(err)
		}
		if compareDocument(t, fmt.Sprintf("doc %d", i), did, doc) {
			withKey++
		}
	}
	t.Logf("%d of 5000 documents declare a usable #atproto key", withKey)
	if withKey < 500 || withKey > 4500 {
		t.Fatalf("document corpus is lopsided: %d with a usable key", withKey)
	}
}

// compareDocument decodes doc the way each side did (indigo's DIDDocument;
// cocoon's identity.DidDoc, as Passport returns it) and compares the parsed
// identities. It reports whether a usable #atproto key was found.
func compareDocument(t *testing.T, name, did string, doc []byte) bool {
	t.Helper()
	var idoc indigoid.DIDDocument
	if err := json.Unmarshal(doc, &idoc); err != nil {
		t.Fatalf("%s: indigo decode: %v", name, err)
	}
	iident := indigoid.ParseIdentity(&idoc)
	var cdoc identity.DidDoc
	if err := json.Unmarshal(doc, &cdoc); err != nil {
		t.Fatalf("%s: cocoon decode: %v", name, err)
	}
	cident := identity.ParseAtprotoIdentity(did, cdoc.AlsoKnownAs, cdoc.VerificationMethods, cdoc.Service)

	ikeys := map[string]identity.VerificationMethod{}
	for k, v := range iident.Keys {
		ikeys[k] = identity.VerificationMethod{Type: v.Type, PublicKeyMultibase: v.PublicKeyMultibase}
	}
	if !reflect.DeepEqual(ikeys, cident.Keys) {
		t.Errorf("%s: keys indigo %v, cocoon %v\n%s", name, ikeys, cident.Keys, doc)
	}
	isvcs := map[string]identity.ServiceEndpoint{}
	for k, v := range iident.Services {
		isvcs[k] = identity.ServiceEndpoint{Type: v.Type, URL: v.URL}
	}
	if !reflect.DeepEqual(isvcs, cident.Services) {
		t.Errorf("%s: services indigo %v, cocoon %v", name, isvcs, cident.Services)
	}
	if iident.PDSEndpoint() != cident.PDSEndpoint() {
		t.Errorf("%s: PDS indigo %q, cocoon %q", name, iident.PDSEndpoint(), cident.PDSEndpoint())
	}
	ih, ierr := iident.DeclaredHandle()
	ch, cerr := cident.DeclaredHandle()
	if (ierr == nil) != (cerr == nil) || ih.String() != ch {
		t.Errorf("%s: handle indigo %q/%v, cocoon %q/%v", name, ih, ierr, ch, cerr)
	}

	ik, ierr := iident.PublicKey()
	ck, cerr := cident.PublicKey()
	if (ierr == nil) != (cerr == nil) {
		t.Errorf("%s: key indigo err=%v, cocoon err=%v\n%s", name, ierr, cerr, doc)
		return false
	}
	if ierr != nil {
		return false
	}
	if ik.DIDKey() != ck.DIDKey() {
		t.Errorf("%s: key indigo %s, cocoon %s", name, ik.DIDKey(), ck.DIDKey())
	}
	// AtprotoSigningKey is the shortcut service auth and handle updates use.
	sk, err := identity.AtprotoSigningKey(did, cdoc.VerificationMethods)
	if err != nil || sk.DIDKey() != ck.DIDKey() {
		t.Errorf("%s: AtprotoSigningKey %v, %v", name, sk, err)
	}
	return true
}

// Documents from the atproto interop fixtures shipped with indigo.
func TestIdentityInteropDocumentsMatchIndigo(t *testing.T) {
	compared := 0
	for _, path := range indigoTestdata(t, "atproto/identity/testdata", ".json") {
		raw := readFile(t, path)
		var probe struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(raw, &probe) != nil {
			continue
		}
		if _, err := syntax.ParseDID(probe.ID); err != nil {
			continue
		}
		var idoc indigoid.DIDDocument
		var cdoc identity.DidDoc
		if json.Unmarshal(raw, &idoc) != nil || json.Unmarshal(raw, &cdoc) != nil {
			continue
		}
		compareDocument(t, path, probe.ID, raw)
		compared++
	}
	if compared < 3 {
		t.Fatalf("compared %d interop documents, want 3", compared)
	}
}
