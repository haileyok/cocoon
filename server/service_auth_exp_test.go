package server

import (
	"context"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/haileyok/cocoon/identity"
)

// An inbound service token (createAccount's, for migration) must carry exp,
// as in the reference PDS; one without it would be valid forever.
func TestInboundServiceAuthRequiresExp(t *testing.T) {
	s := newTestServer(t)
	acct := s.createTestAccount(t, "svcexp.pds.test")
	k, err := atcrypto.ParsePrivateBytesK256(acct.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := k.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	cache := identity.NewMemCache(10)
	if err := cache.PutDoc(acct.Did, &identity.DidDoc{
		Id: acct.Did,
		VerificationMethods: []identity.DidDocVerificationMethod{{
			Id: acct.Did + "#atproto", Type: "Multikey", Controller: acct.Did, PublicKeyMultibase: pub.Multibase(),
		}},
	}); err != nil {
		t.Fatal(err)
	}
	s.passport = identity.NewPassport(nil, cache)
	const lxm = "com.atproto.server.createAccount"
	ctx := context.Background()

	valid := mintServiceAuthToken(t, acct.SigningKey, acct.Did, testDid, lxm, time.Now().Add(time.Minute))
	if iss, err := s.validateServiceAuth(ctx, valid, lxm); err != nil || iss != acct.Did {
		t.Fatalf("valid token: iss=%q err=%v", iss, err)
	}
	expired := mintServiceAuthToken(t, acct.SigningKey, acct.Did, testDid, lxm, time.Now().Add(-time.Minute))
	if _, err := s.validateServiceAuth(ctx, expired, lxm); err == nil {
		t.Fatal("expired token accepted")
	}
	noExp := signServiceAuthClaims(t, acct.SigningKey, map[string]any{"iss": acct.Did, "aud": testDid, "lxm": lxm, "iat": time.Now().Unix()})
	if _, err := s.validateServiceAuth(ctx, noExp, lxm); err == nil {
		t.Fatal("token without exp accepted")
	}
	noIss := signServiceAuthClaims(t, acct.SigningKey, map[string]any{"aud": testDid, "lxm": lxm, "exp": time.Now().Add(time.Minute).Unix()})
	if _, err := s.validateServiceAuth(ctx, noIss, lxm); err == nil {
		t.Fatal("token without iss accepted")
	}
}
