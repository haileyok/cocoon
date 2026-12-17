// Command check proves that both servers of a pair can reach the fake
// internet through their own production code paths. Without it, a server that
// silently refuses to fetch anything would look like a contract difference.
//
// Each positive check must succeed on both servers and each control must fail
// on both, so a server that accepts or refuses everything is caught too. It
// leaves one deactivated account on each server.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/haileyok/cocoon/conformance/internal/wire"
)

var (
	zone    = os.Getenv("CONF_ZONE")
	control = os.Getenv("CONF_CONTROL")
	run     = fmt.Sprintf("%010x", time.Now().UnixNano()&0xffffffffff) // normalize.go expects 10 digits
)

func main() {
	failed := false
	for _, s := range []struct{ slot, base string }{{"a", os.Getenv("CONF_A")}, {"b", os.Getenv("CONF_B")}} {
		kind := os.Getenv("CONF_" + strings.ToUpper(s.slot) + "_KIND")
		for _, c := range []struct {
			name string
			want bool
			why  string // what a control's refusal must say, so it fails for the right reason
			do   func(slot, base string) (int, string)
		}{
			{"service auth from a did:web issuer", true, "", serviceAuth(false, "")},
			{"  control: the same with a bad signature", false, "signature|authorization token", serviceAuth(true, "")},
			// confnet listens on loopback too, so this would succeed without the
			// server's own SSRF protection.
			{"  control: an issuer at a loopback address", false, "", serviceAuth(false, ".loopback")},
			{"PAR from a discoverable client", true, "", par("client-" + run + "." + zone)},
			{"  control: the same for a host that doesn't resolve", false, "(?i)client.*(metadata|fetch|get)", par("client-" + run + ".nx." + zone)},
		} {
			status, body := c.do(s.slot, s.base)
			ok := (status == 200 || status == 201) == c.want && regexp.MustCompile(c.why).MatchString(body)
			verdict := "ok  "
			if !ok {
				verdict, failed = "FAIL", true
			}
			fmt.Printf("%s %s (%s) %-52s %d %.160s\n", verdict, s.slot, kind, c.name, status, body)
		}
	}
	if failed {
		fmt.Println("PAIR-CHECK-FAIL: results from this pair can't be trusted")
		os.Exit(1)
	}
	fmt.Println("PAIR-CHECK-PASS")
}

func respond(host, path string, doc any) {
	body, _ := json.Marshal(doc)
	req, _ := json.Marshal(map[string]any{
		"host": host, "path": path, "status": 200, "body": body,
		"headers": map[string][]string{"Content-Type": {"application/json"}},
	})
	resp, err := http.Post(control+"/respond", "application/json", bytes.NewReader(req))
	if err != nil || resp.StatusCode != 200 {
		fmt.Fprintln(os.Stderr, "confnet refused a response:", err)
		os.Exit(1)
	}
	resp.Body.Close()
}

// serviceAuth moves an existing did:web account to the server, which has to
// resolve the issuer's document to check the token. As in any migration, the
// document still names the old PDS at this point.
func serviceAuth(tamper bool, sub string) func(slot, base string) (int, string) {
	return func(slot, base string) (int, string) {
		issuer := fmt.Sprintf("issuer-%s-%s%s.%s", slot, run, sub, zone)
		if tamper {
			issuer = "bad-" + issuer
		}
		did, host, key := "did:web:"+issuer, slot+"."+zone, wire.NewKey()
		handle := fmt.Sprintf("mover%s%d.%s", run, len(sub), host)
		respond(issuer, "/.well-known/did.json", map[string]any{
			"@context": []string{"https://www.w3.org/ns/did/v1"}, "id": did, "alsoKnownAs": []string{"at://" + handle},
			"verificationMethod": []any{map[string]string{"id": did + "#atproto", "type": "Multikey", "controller": did, "publicKeyMultibase": key.Multikey()}},
			"service":            []any{map[string]string{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": "https://old-pds." + zone}},
		})
		signer := key
		if tamper {
			signer = wire.NewKey()
		}
		now := time.Now().Unix()
		tok := signer.SignJWT(map[string]any{"typ": "JWT"}, map[string]any{
			"iss": did, "aud": "did:web:" + host, "lxm": "com.atproto.server.createAccount", "iat": now, "exp": now + 60, "jti": rand.Text(),
		})
		body, _ := json.Marshal(map[string]string{"did": did, "handle": handle, "email": fmt.Sprintf("mover%s%d@%s", run, len(sub), host), "password": "password-mover"})
		st, b, _ := do(base, host, "/xrpc/com.atproto.server.createAccount", "application/json", body, http.Header{"Authorization": {"Bearer " + tok}})
		return st, b
	}
}

// par pushes an authorization request, which makes the server fetch the
// client's metadata document.
func par(client string) func(slot, base string) (int, string) {
	return func(slot, base string) (int, string) {
		host := slot + "." + zone
		id := "https://" + client + "/client-metadata.json"
		redirect := "https://" + client + "/callback"
		respond(client, "/client-metadata.json", map[string]any{
			"client_id": id, "client_name": "check", "client_uri": "https://" + client, "redirect_uris": []string{redirect},
			"scope": "atproto", "grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
			"application_type": "web", "token_endpoint_auth_method": "none", "dpop_bound_access_tokens": true,
		})
		challenge := sha256.Sum256([]byte(strings.Repeat("v", 43)))
		form := url.Values{
			"client_id": {id}, "redirect_uri": {redirect}, "response_type": {"code"}, "scope": {"atproto"}, "state": {"s"},
			"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
		}.Encode()
		key, nonce := wire.NewKey(), ""
		for try := 0; ; try++ {
			claims := map[string]any{"jti": rand.Text(), "htm": "POST", "htu": "https://" + host + "/oauth/par", "iat": time.Now().Unix()}
			if nonce != "" {
				claims["nonce"] = nonce
			}
			proof := key.SignJWT(map[string]any{"typ": "dpop+jwt", "jwk": key.JWK()}, claims)
			st, b, h := do(base, host, "/oauth/par", "application/x-www-form-urlencoded", []byte(form), http.Header{"Dpop": {proof}})
			if next := h.Get("Dpop-Nonce"); try == 0 && next != "" && strings.Contains(b, "use_dpop_nonce") {
				nonce = next
				continue
			}
			return st, b
		}
	}
}

func do(base, host, path, ct string, body []byte, h http.Header) (int, string, http.Header) {
	req, _ := http.NewRequest("POST", base+path, bytes.NewReader(body))
	req.Host = host
	req.Header = h
	h.Set("Content-Type", ct)
	h.Set("X-Forwarded-Proto", "https")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err.Error(), http.Header{}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(b)), resp.Header
}
