package server

import (
	"encoding/base64"
	"encoding/json"
	"math/rand/v2"
	"strings"
	"testing"
)

// A service token's text is what it was when it was made from maps, whatever is
// in the claims.
func TestServiceTokenText(t *testing.T) {
	s, account := endpointTestServer(t)
	signer := signerOf(mustRepoActor(t, s, account.Did))
	r := rand.New(rand.NewPCG(1, 2))
	pieces := []string{"did:web:", "example.com", "#", "app.bsky.feed.getTimeline", `"`, `\`, "<", ">", "&", "/", "\n", "\x00", "\x7f", "\xff", "\u2028", "é", "😀", "%2F"}
	text := func() string {
		var b strings.Builder
		for range r.IntN(5) {
			b.WriteString(pieces[r.IntN(len(pieces))])
		}
		return b.String()
	}
	for range 2000 {
		signer.did = text()
		aud, lxm, iat, exp := text(), text(), int(r.Int64())-int(r.Int64()), r.IntN(2000000000)
		token, err := s.signTokenAs(signer, aud, lxm, iat, exp)
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(token, ".")
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatal(err)
		}
		var got struct{ Jti string }
		if err := json.Unmarshal(payload, &got); err != nil || len(got.Jti) != 36 {
			t.Fatalf("%q: jti %q, %v", payload, got.Jti, err)
		}
		header, _ := json.Marshal(map[string]string{"alg": "ES256K", "typ": "JWT"})
		claims := map[string]any{"iss": signer.did, "aud": aud, "jti": got.Jti, "iat": iat, "exp": exp}
		if lxm != "" {
			claims["lxm"] = lxm
		}
		want, _ := json.Marshal(claims)
		if string(payload) != string(want) || parts[0] != base64.RawURLEncoding.EncodeToString(header) {
			t.Fatalf("got %s.%s, want %s.%s", parts[0], payload, header, want)
		}
	}
}
