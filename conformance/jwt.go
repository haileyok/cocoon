package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// decodeJWT turns a token into a tree of its header and claims. Where the
// issuer's key is known, the signature is verified.
func decodeJWT(tok string, keyFor func(did, use string) (string, bool)) any {
	parts := strings.Split(tok, ".")
	dec := func(s string) (map[string]any, error) {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			return nil, err
		}
		v, err := parseJSON(b)
		m, ok := v.(map[string]any)
		if err != nil || !ok {
			return nil, fmt.Errorf("not an object: %v", err)
		}
		return m, nil
	}
	hdr, err1 := dec(parts[0])
	claims, err2 := dec(parts[1])
	if err1 != nil || err2 != nil {
		return map[string]any{"$jwt": "unreadable"}
	}
	out := map[string]any{"header": hdr, "claims": claims}
	// A time at or before iat was asked for in the request; it stays as it is.
	if iat, exp := claims["iat"], claims["exp"]; iat != nil && atoi(exp) > atoi(iat) {
		out["lifetime"] = json.Number(fmt.Sprint(atoi(exp) - atoi(iat)))
		// The lifetime says when it expires. The time itself could fall on
		// either side of a second.
		delete(claims, "exp")
	}
	for _, k := range []string{"iat", "exp", "nbf"} {
		if v, ok := claims[k].(json.Number); ok {
			if i, err := v.Int64(); err == nil {
				claims[k] = epoch(i)
			}
		}
	}
	out["sig"] = "unchecked"
	if iss, ok := claims["iss"].(string); ok && keyFor != nil {
		did, _, _ := strings.Cut(iss, "#")
		if key, ok := keyFor(did, "atproto"); ok {
			sig, err := base64.RawURLEncoding.DecodeString(parts[2])
			out["sig"] = "INVALID"
			if err == nil && verifySig(key, []byte(parts[0]+"."+parts[1]), sig) {
				out["sig"] = "valid"
			}
		}
	}
	return map[string]any{"$jwt": out}
}

// verifySig checks a compact, low-S ECDSA signature by a multikey
// (zQ3s... for k256, zDna... for p256) over sha256(msg).
func verifySig(multikey string, msg, sig []byte) bool {
	raw, ok := b58decode(strings.TrimPrefix(strings.TrimPrefix(multikey, "did:key:"), "z"))
	if !ok || len(raw) != 35 || len(sig) != 64 {
		return false
	}
	sum := sha256.Sum256(msg)
	switch {
	case raw[0] == 0xe7 && raw[1] == 0x01:
		pub, err := secp256k1.ParsePubKey(raw[2:])
		if err != nil {
			return false
		}
		var r, s secp256k1.ModNScalar
		if r.SetByteSlice(sig[:32]) || s.SetByteSlice(sig[32:]) || s.IsOverHalfOrder() {
			return false
		}
		return dcrecdsa.NewSignature(&r, &s).Verify(sum[:], pub)
	case raw[0] == 0x80 && raw[1] == 0x24:
		x, y := elliptic.UnmarshalCompressed(elliptic.P256(), raw[2:])
		if x == nil {
			return false
		}
		s := new(big.Int).SetBytes(sig[32:])
		if half := new(big.Int).Rsh(elliptic.P256().Params().N, 1); s.Cmp(half) > 0 {
			return false
		}
		return ecdsa.Verify(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, sum[:], new(big.Int).SetBytes(sig[:32]), s)
	}
	return false
}

const b58alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

func b58decode(s string) ([]byte, bool) {
	n := new(big.Int)
	for _, c := range []byte(s) {
		i := bytes.IndexByte([]byte(b58alphabet), c)
		if i < 0 {
			return nil, false
		}
		n.Mul(n, big.NewInt(58)).Add(n, big.NewInt(int64(i)))
	}
	return n.Bytes(), true
}

func parseJSON(b []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if d.More() {
		return nil, fmt.Errorf("data after the JSON document")
	}
	return v, nil
}

func atoi(v any) int {
	n, ok := v.(json.Number)
	if !ok {
		return -1
	}
	i, err := n.Int64()
	if err != nil {
		return -1
	}
	return int(i)
}

func jsonNumber(s string) json.Number { return json.Number(s) }
