package main

import (
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"strings"

	"github.com/haileyok/cocoon/conformance/internal/wire"
)

// A repo host authenticates what it tells a credential's holder about a space
// with a MAC. Its key comes from HPKE with the account's #atproto_kem key, so
// only the account's own host can make it. This is the reader's side, written
// from the reference's packages/space (kem.ts, mac.ts) on Go's own HPKE.

var macProfiles = map[string]string{
	"getRecord": "atproto-space-record", "getLatestCommit": "atproto-space-commit",
	"getRepo": "atproto-space-commit", "listRepoOps": "atproto-space-commit",
}

type macRequest struct {
	header string // the response header the MAC covers
	params [2]string
	secret [2][]byte
	accept [2]string
}

// newMACRequest prepares a request for a MAC by an account's host, or nil for
// methods without one.
func newMACRequest(r *Run, method, account string) *macRequest {
	profile := macProfiles[method]
	if profile == "" {
		return nil
	}
	m := &macRequest{header: profile}
	for i := range r.env.sides {
		mk, ok := r.env.keyFor(r.vars[i][account+".did"], "atproto_kem")
		if !ok {
			r.harnessError("MAC", "%s has no #atproto_kem key", account)
			return nil
		}
		raw, ok := b58decode(strings.TrimPrefix(strings.TrimPrefix(mk, "did:key:"), "z"))
		if !ok || len(raw) != 35 {
			r.harnessError("MAC", "bad kem key %s", mk)
			return nil
		}
		x, y := elliptic.UnmarshalCompressed(elliptic.P256(), raw[2:])
		pub, err := hpke.DHKEM(ecdh.P256()).NewPublicKey(elliptic.Marshal(elliptic.P256(), x, y))
		if err != nil {
			r.harnessError("MAC", "%v", err)
			return nil
		}
		enc, sender, err := hpke.NewSender(pub, hpke.HKDFSHA256(), hpke.ExportOnly(), []byte("atproto-mac"))
		if err != nil {
			r.harnessError("MAC", "%v", err)
			return nil
		}
		if m.secret[i], err = sender.Export("", 32); err != nil {
			r.harnessError("MAC", "%v", err)
			return nil
		}
		ex, ey := elliptic.Unmarshal(elliptic.P256(), enc)
		share := "did:key:z" + wire.B58Encode(append([]byte{0x80, 0x24}, elliptic.MarshalCompressed(elliptic.P256(), ex, ey)...))
		m.params[i] = `("` + profile + `";sf);keyid="` + share + `";tag="` + profile + `"`
		m.accept[i] = "mac=" + m.params[i]
	}
	return m
}

// check verifies the MACs that came back and records whether they differ.
func (m *macRequest) check(res *Result) {
	if m == nil || !res.ran || res.resp[0].Status != 200 || res.resp[1].Status != 200 {
		return
	}
	var got [2]string
	for i, resp := range res.resp {
		base := `"` + m.header + `";sf: ` + resp.Headers.Get(m.header) + "\n" + `"@signature-params": ` + m.params[i]
		h := hmac.New(sha256.New, m.secret[i])
		h.Write([]byte(base))
		want := "mac=:" + base64.StdEncoding.EncodeToString(h.Sum(nil)) + ":"
		switch resp.Headers.Get("Signature") {
		case want:
			got[i] = "valid"
		case "":
			got[i] = "absent"
		default:
			got[i] = "INVALID"
		}
		if res.r.env.sides[i].Kind == "ref" && got[i] != "valid" {
			res.r.harnessError(res.step, "the reference's MAC is %s", got[i])
		}
	}
	for _, d := range res.r.pairs.diff(got[0], got[1]) {
		d.Path = "MAC"
		res.r.findings = append(res.r.findings, Finding{Scenario: res.r.name, Step: res.step, Endpoint: res.ep, Delta: d, Request: res.req})
	}
}
