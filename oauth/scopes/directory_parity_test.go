package scopes

// Differential test against indigo's identity.BaseDirectory, which this
// directory replaced: _lexicon NSID resolution, DID document fetches, and
// LookupDID including indigo's handle verification. Delete with the rest of
// the indigo comparison tests once indigo leaves go.mod.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"testing"

	indigoid "github.com/bluesky-social/indigo/atproto/identity"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/haileyok/cocoon/identity"
	"github.com/jcalabro/atmos"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"golang.org/x/net/dns/dnsmessage"
)

// dnsAnswer is a stub DNS answer: TXT strings, or an RCode failure.
type dnsAnswer struct {
	txt   []string
	rcode dnsmessage.RCode
}

// stubDNS answers from answers (keyed by lower-case name without the final
// dot, and also answering that name with any search suffix); every other
// name is NXDOMAIN.
func stubDNS(t *testing.T, answers map[string]dnsAnswer) *net.Resolver {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var msg dnsmessage.Message
			if msg.Unpack(buf[:n]) != nil {
				continue
			}
			msg.Header.Response = true
			msg.Header.RecursionAvailable = true
			msg.Header.Authoritative = true
			for _, q := range msg.Questions {
				name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
				a, ok := answers[name]
				// The resolver retries with resolv.conf search suffixes;
				// answer those as for the bare name.
				for k, v := range answers {
					if !ok && strings.HasPrefix(name, k+".") {
						a, ok = v, true
					}
				}
				switch {
				case !ok:
					msg.Header.RCode = dnsmessage.RCodeNameError
				case a.rcode != 0:
					msg.Header.RCode = a.rcode
				case q.Type == dnsmessage.TypeTXT:
					h := dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: dnsmessage.ClassINET}
					for _, s := range a.txt {
						msg.Answers = append(msg.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.TXTResource{TXT: []string{s}}})
					}
				}
			}
			packet, err := msg.Pack()
			if err == nil {
				_, _ = conn.WriteTo(packet, addr)
			}
		}
	}()
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", conn.LocalAddr().String())
	}}
}

type stubResponse struct {
	status int
	body   string
	err    error
}

type stubTransport map[string]stubResponse

func (s stubTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r, ok := s[req.URL.String()]
	if !ok {
		r = stubResponse{err: &net.DNSError{Err: "no such host", Name: req.URL.Hostname(), IsNotFound: true}}
	}
	if r.err != nil {
		return nil, r.err
	}
	return &http.Response{StatusCode: r.status, Body: io.NopCloser(strings.NewReader(r.body)), Header: http.Header{}, Request: req}, nil
}

func TestNSIDResolutionMatchesIndigo(t *testing.T) {
	const good = "did:plc:ewvi7nxzyoun6zhxrhs64oiz"
	answers := map[string]dnsAnswer{
		"_lexicon.good.example.com":      {txt: []string{"did=" + good}},
		"_lexicon.multi.example.com":     {txt: []string{"v=spf1", "did=" + good, "did=did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}},
		"_lexicon.bad.example.com":       {txt: []string{"did=not-a-did"}},
		"_lexicon.nodid.example.com":     {txt: []string{"hello"}},
		"_lexicon.empty.example.com":     {txt: []string{"did="}},
		"_lexicon.web.example.com":       {txt: []string{"did=did:web:example.com"}},
		"_lexicon.spaced.example.com":    {txt: []string{"did= " + good}},
		"_lexicon.servfail.example.com":  {rcode: dnsmessage.RCodeServerFailure},
		"_lexicon.refused.example.com":   {rcode: dnsmessage.RCodeRefused},
		"_lexicon.upper.example.com":     {txt: []string{"DID=" + good}},
		"_lexicon.mixedcase.example.com": {txt: []string{"did=" + good}},
	}
	resolver := stubDNS(t, answers)
	idir := &indigoid.BaseDirectory{Resolver: net.Resolver{PreferGo: true, Dial: resolver.Dial}}
	cdir := &nsidResolver{Resolver: net.Resolver{PreferGo: true, Dial: resolver.Dial}}
	for _, nsid := range []string{
		"com.example.good.lexicon", "com.example.multi.lexicon", "com.example.bad.lexicon", "com.example.nodid.lexicon",
		"com.example.empty.lexicon", "com.example.web.lexicon", "com.example.spaced.lexicon", "com.example.servfail.lexicon",
		"com.example.refused.lexicon", "com.example.upper.lexicon", "com.example.missing.lexicon", "COM.Example.MixedCase.lexicon",
		"com.example.good.sub.lexicon",
	} {
		t.Run(nsid, func(t *testing.T) {
			idid, ierr := idir.ResolveNSID(t.Context(), syntax.NSID(nsid))
			cdid, cerr := cdir.ResolveNSID(t.Context(), atmos.NSID(nsid))
			if (ierr == nil) != (cerr == nil) || idid.String() != cdid.String() {
				t.Fatalf("indigo %q/%v, cocoon %q/%v", idid, ierr, cdid, cerr)
			}
			// indigo reports a TXT answer without a usable did= record with its
			// handle errors; the class (not found or failed) is what matters.
			inotFound := errors.Is(ierr, indigoid.ErrNSIDNotFound) || errors.Is(ierr, indigoid.ErrHandleNotFound)
			ifailed := errors.Is(ierr, indigoid.ErrNSIDResolutionFailed) || errors.Is(ierr, indigoid.ErrHandleResolutionFailed)
			if inotFound != errors.Is(cerr, ErrNSIDNotFound) || ifailed != errors.Is(cerr, ErrNSIDResolutionFailed) {
				t.Fatalf("error class: indigo %v, cocoon %v", ierr, cerr)
			}
		})
	}
}

func TestDIDLookupMatchesIndigo(t *testing.T) {
	const plcDID = "did:plc:ewvi7nxzyoun6zhxrhs64oiz"
	const webDID = "did:web:id.example.com"
	key, err := atcrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	pub := key.PublicKey().Multibase()
	docFor := func(did string, aka ...string) string {
		b, _ := json.Marshal(map[string]any{
			"id":          did,
			"alsoKnownAs": aka,
			"verificationMethod": []map[string]string{
				{"id": did + "#atproto", "type": "Multikey", "controller": did, "publicKeyMultibase": pub},
			},
			"service": []map[string]string{
				{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": "https://pds.example.com"},
			},
		})
		return string(b)
	}
	// Handle outcomes, as DNS and well-known answers.
	dns := map[string]dnsAnswer{
		"_atproto.verified.example.com":  {txt: []string{"did=" + plcDID}},
		"_atproto.webverified.example":   {txt: []string{"did=" + webDID}},
		"_atproto.elsewhere.example.com": {txt: []string{"did=did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}},
		"_atproto.servfail.example.com":  {rcode: dnsmessage.RCodeServerFailure},
		"_atproto.baddid.example.com":    {txt: []string{"did=nope"}},
	}
	http200 := func(body string) stubResponse { return stubResponse{status: 200, body: body} }
	transport := stubTransport{
		"https://wellknown.example.com/.well-known/atproto-did": http200(plcDID),
		"https://wkother.example.com/.well-known/atproto-did":   http200("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"),
		"https://wk500.example.com/.well-known/atproto-did":     {status: 500},
		"https://wkerr.example.com/.well-known/atproto-did":     {err: errors.New("connection reset")},
		"https://alice.bsky.social/.well-known/atproto-did":     http200(plcDID),
	}
	handles := [][]string{
		nil,
		{"at://verified.example.com"},
		{"at://Verified.Example.COM"},
		{"at://elsewhere.example.com"},
		{"at://servfail.example.com"},
		{"at://baddid.example.com"},
		{"at://wellknown.example.com"},
		{"at://wkother.example.com"},
		{"at://wk500.example.com"},
		{"at://wkerr.example.com"},
		{"at://nothing.example.com"},
		{"at://alice.bsky.social"},
		{"at://alice.local"},
		{"at://alice.onion"},
		{"at://handle.invalid"},
		{"at://alice.test"},
		{"at://not_a_handle", "at://alice.local"},
		{"https://alice.local"},
		{"at://"},
	}
	type docCase struct {
		name string
		resp stubResponse
	}
	docs := func(did string) []docCase {
		var out []docCase
		for i, aka := range handles {
			out = append(out, docCase{fmt.Sprintf("handle %d %v", i, aka), http200(docFor(did, aka...))})
		}
		return append(out,
			docCase{"404", stubResponse{status: 404}},
			docCase{"500", stubResponse{status: 500}},
			docCase{"302", stubResponse{status: 302}},
			docCase{"transport error", stubResponse{err: errors.New("connection reset")}},
			docCase{"invalid JSON", http200("{")},
			docCase{"wrong id", http200(docFor("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"))},
			docCase{"invalid id", http200(`{"id":"not a did"}`)},
			docCase{"empty id", http200(`{"id":""}`)},
			docCase{"null id", http200(`{"id":null}`)},
			docCase{"numeric id", http200(`{"id":5}`)},
			docCase{"object endpoint", http200(`{"id":"` + did + `","service":[{"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":{"uri":"https://x"}}]}`)},
			docCase{"aka not array", http200(`{"id":"` + did + `","alsoKnownAs":"at://alice.example.com"}`)},
			docCase{"methods only", http200(`{"id":"` + did + `","verificationMethod":[{"id":"#atproto","type":"Multikey","controller":"` + did + `","publicKeyMultibase":"` + pub + `"}]}`)},
			docCase{"bare", http200(`{"id":"` + did + `"}`)},
		)
	}

	rejected := map[string]bool{}
	run := func(t *testing.T, did, docURL string, c docCase) {
		tr := stubTransport{}
		for k, v := range transport {
			tr[k] = v
		}
		tr[docURL] = c.resp
		client := http.Client{Transport: tr}
		resolver := stubDNS(t, dns)
		idir := &indigoid.BaseDirectory{
			PLCURL: "https://plc.example.com", HTTPClient: client, Resolver: net.Resolver{PreferGo: true, Dial: resolver.Dial},
			TryAuthoritativeDNS: true, SkipDNSDomainSuffixes: []string{".bsky.social"},
		}
		cdir := &baseDirectory{PLCURL: "https://plc.example.com", HTTPClient: client}
		iident, ierr := idir.LookupDID(t.Context(), syntax.DID(did))
		cident, cerr := cdir.LookupDID(t.Context(), atmos.DID(did))
		rejected[t.Name()] = cerr != nil
		if (ierr == nil) != (cerr == nil) {
			t.Fatalf("indigo err=%v, cocoon err=%v", ierr, cerr)
		}
		if errors.Is(ierr, indigoid.ErrDIDNotFound) != errors.Is(cerr, ErrDIDNotFound) ||
			errors.Is(ierr, indigoid.ErrDIDResolutionFailed) != errors.Is(cerr, ErrDIDResolutionFailed) {
			t.Fatalf("error class: indigo %v, cocoon %v", ierr, cerr)
		}
		if ierr != nil {
			return
		}
		compareLookup(t, iident, cident)
	}
	for _, c := range docs(plcDID) {
		t.Run("plc/"+c.name, func(t *testing.T) { run(t, plcDID, "https://plc.example.com/"+plcDID, c) })
	}
	for _, c := range docs(webDID) {
		t.Run("web/"+c.name, func(t *testing.T) { run(t, webDID, "https://id.example.com/.well-known/did.json", c) })
	}
	for _, did := range []string{"did:web:id.local", "did:web:localhost%3A8080", "did:key:" + pub, "did:web:ID.Example.com"} {
		t.Run(did, func(t *testing.T) {
			run(t, did, "https://id.example.com/.well-known/did.json", docCase{"doc", http200(docFor(did))})
		})
	}
	// Controls: both sides refused these, and accepted the rest.
	n := 0
	for name, r := range rejected {
		if r {
			n++
		}
		for _, want := range []string{"at://alice.local", "alice.onion", "handle.invalid", "404", "wrong_id", "object_endpoint", "did:web:id.local", "did:key"} {
			if strings.Contains(name, want) && !r {
				t.Errorf("%s was accepted", name)
			}
		}
		for _, want := range []string{"verified", "elsewhere", "servfail", "wk500", "wkerr", "nothing", "alice.test", "bare"} {
			if strings.Contains(name, want) && r {
				t.Errorf("%s was refused", name)
			}
		}
	}
	t.Logf("%d of %d lookups refused by both", n, len(rejected))
}

func compareLookup(t *testing.T, i *indigoid.Identity, c *identity.AtprotoIdentity) {
	t.Helper()
	if i.DID.String() != c.DID {
		t.Errorf("DID indigo %s, cocoon %s", i.DID, c.DID)
	}
	if i.PDSEndpoint() != c.PDSEndpoint() {
		t.Errorf("PDS indigo %q, cocoon %q", i.PDSEndpoint(), c.PDSEndpoint())
	}
	ikeys := map[string]identity.VerificationMethod{}
	for k, v := range i.Keys {
		ikeys[k] = identity.VerificationMethod{Type: v.Type, PublicKeyMultibase: v.PublicKeyMultibase}
	}
	if !reflect.DeepEqual(ikeys, c.Keys) {
		t.Errorf("keys indigo %v, cocoon %v", ikeys, c.Keys)
	}
	ik, ierr := i.PublicKey()
	ck, cerr := c.PublicKey()
	if (ierr == nil) != (cerr == nil) || (ierr == nil && ik.DIDKey() != ck.DIDKey()) {
		t.Errorf("key indigo %v/%v, cocoon %v/%v", ik, ierr, ck, cerr)
	}
}
