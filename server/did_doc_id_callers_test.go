package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/space"
	atcrypto "github.com/jcalabro/atmos/crypto"
)

// As identity.ParseAtprotoIdentity does, didDocKey counts a verification
// method only when the document's DID controls it, and a method another DID
// controls does not hide a later one with the same id.
func TestDidDocKeyRequiresController(t *testing.T) {
	const did = "did:plc:abcdefghijklmnopqrstuvwx"
	mine, theirs := newK256Key(t), newK256Key(t)
	method := func(id, controller string, key atcrypto.PrivateKey) identity.DidDocVerificationMethod {
		return identity.DidDocVerificationMethod{Id: id, Type: "Multikey", Controller: controller, PublicKeyMultibase: key.PublicKey().Multibase()}
	}
	for _, tc := range []struct {
		name    string
		methods []identity.DidDocVerificationMethod
		want    string
	}{
		{"controlled", []identity.DidDocVerificationMethod{method("#atproto", did, mine)}, mine.PublicKey().DIDKey()},
		{"full id", []identity.DidDocVerificationMethod{method(did+"#atproto", did, mine)}, mine.PublicKey().DIDKey()},
		{"other controller", []identity.DidDocVerificationMethod{method("#atproto", "did:plc:zzzzzzzzzzzzzzzzzzzzzzzz", theirs)}, ""},
		{"no controller", []identity.DidDocVerificationMethod{method(did+"#atproto", "", theirs)}, ""},
		{"other controller first", []identity.DidDocVerificationMethod{
			method("#atproto", "did:web:evil.example", theirs),
			method(did+"#atproto", did, mine),
		}, mine.PublicKey().DIDKey()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := didDocKey(&identity.DidDoc{Id: did, VerificationMethods: tc.methods}, "atproto")
			if got != tc.want || ok != (tc.want != "") {
				t.Fatalf("didDocKey = %q, %v; want %q", got, ok, tc.want)
			}
		})
	}
}

func newK256Key(t *testing.T) *atcrypto.K256PrivateKey {
	t.Helper()
	k, err := atcrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// mismatchedDidDocPassport answers every did:plc with a document for another
// DID, which identity.FetchDidDoc refuses with a DidDocIdMismatchError.
func mismatchedDidDocPassport(t *testing.T) *identity.Passport {
	t.Helper()
	plc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"did:plc:zzzzzzzzzzzzzzzzzzzzzzzz"}`))
	}))
	t.Cleanup(plc.Close)
	return identity.NewPassport(nil, identity.NewMemCache(10), identity.WithPlcURL(plc.URL))
}

// The reference answers describeRepo's resolution failures, a document for
// another DID among them, with 400 InvalidRequest "Could not resolve DID: …".
func TestDescribeRepoDidDocIdMismatch(t *testing.T) {
	s, account := endpointTestServer(t)
	s.passport = mismatchedDidDocPassport(t)
	w := serve(s, http.MethodGet, "/xrpc/com.atproto.repo.describeRepo?repo="+account.Did, "", nil)
	var body map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if w.Code != 400 || body["error"] != "InvalidRequest" || !strings.HasPrefix(body["message"], "Could not resolve DID: ") {
		t.Fatalf("describeRepo: %d %s", w.Code, w.Body.String())
	}
}

// A space token whose issuer's document is for another DID: as in the
// reference, where the resolver throws and verifySpaceToken reports a bad
// token, it is 401 BadJwt ("Invalid credential token: …"), and for a
// delegation token 400 InvalidDelegationToken. BadJwtIss stays for a DID that
// resolves to nothing.
func TestSpaceTokenIssuerDidDocIdMismatch(t *testing.T) {
	const iss = "did:plc:abcdefghijklmnopqrstuvwx"
	key := newK256Key(t)
	ref := space.Ref{Authority: iss, Type: "com.example.board", Skey: "self"}
	credential, err := space.CreateSpaceToken(space.TokenCredential, space.CreateTokenOpts{Iss: iss, Sub: ref.String(), KeyID: key.PublicKey().DIDKey()}, key)
	if err != nil {
		t.Fatal(err)
	}
	delegation, err := space.CreateSpaceToken(space.TokenDelegation, space.CreateTokenOpts{Iss: iss, Sub: ref.String(), Aud: ref.HostAud()}, key)
	if err != nil {
		t.Fatal(err)
	}
	s := newTestServer(t)
	s.passport = mismatchedDidDocPassport(t)

	_, err = s.verifySpaceToken(context.Background(), space.TokenCredential, credential)
	var xe *xrpc.Error
	if !errors.As(err, &xe) || xe.Status != 401 || xe.Name != "BadJwt" || !strings.HasPrefix(xe.Message, "Invalid credential token: ") {
		t.Fatalf("credential: %#v", err)
	}
	_, err = s.verifyDelegationToken(context.Background(), delegation)
	if !errors.As(err, &xe) || xe.Status != 400 || xe.Name != "InvalidDelegationToken" || !strings.HasPrefix(xe.Message, "Invalid delegation token: ") {
		t.Fatalf("delegation: %#v", err)
	}

	notFound := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(notFound.Close)
	s.passport = identity.NewPassport(nil, identity.NewMemCache(10), identity.WithPlcURL(notFound.URL))
	_, err = s.verifySpaceToken(context.Background(), space.TokenCredential, credential)
	if !errors.As(err, &xe) || xe.Status != 401 || xe.Name != "BadJwtIss" {
		t.Fatalf("unresolvable issuer: %#v", err)
	}
}

// Anyone can publish a DID document, and decoding base58 takes time that grows
// with the square of its length: seconds for this one. didDocKey doesn't say why
// it refuses a key, so only the time shows whether it was decoded.
func TestDidDocKeyLongKeyIsCheap(t *testing.T) {
	const did = "did:web:long.example"
	doc := &identity.DidDoc{Id: did, VerificationMethods: []identity.DidDocVerificationMethod{{
		Id: did + "#atproto", Type: "Multikey", Controller: did, PublicKeyMultibase: "z" + strings.Repeat("9", 900_000),
	}}}
	start := time.Now()
	if _, ok := didDocKey(doc, "atproto"); ok {
		t.Error("accepted")
	}
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("took %v", took)
	}
}
