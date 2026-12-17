package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/google/uuid"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/perf/internal/pclient"
	"github.com/haileyok/cocoon/plc"
	"github.com/jcalabro/atmos/crypto"
	"golang.org/x/crypto/scrypt"
)

const (
	accountPassword = "perf-password-1" // as perf/seed
	tokenLifetime   = 90 * 24 * time.Hour
)

func (a *account) email() string {
	return strings.ReplaceAll(a.handle, ".", "-") + "@perf.test"
}

func (a *account) sessionVersion() int64 { return a.createdAt() * 1000 }

func headCAR(c *spilled) ([]byte, error) {
	var out bytes.Buffer
	h, err := carutil.Header(c.cid)
	if err != nil {
		return nil, err
	}
	out.Write(h)
	last := c.blocks[len(c.blocks)-1]
	err = carutil.WriteBlock(&out, last.CID.Bytes(), last.Data)
	return out.Bytes(), err
}

type preference struct{ name, value string }

// preferences are about 2 KB, like those of someone who uses the app.
func (m *model) preferences(a *account) []preference {
	var feeds []string
	for i := range 3 + a.idx%8 {
		b := m.accts[m.byFame[(a.idx+i*7)%min(len(m.byFame), 500)]]
		feeds = append(feeds, fmt.Sprintf(`{"type":"feed","value":"at://%s/app.bsky.feed.generator/feed%d","pinned":%t,"id":"3l%011d"}`, b.did, i, i < 3, i))
	}
	return []preference{
		{"app.bsky.actor.defs#savedFeedsPrefV2", `{"$type":"app.bsky.actor.defs#savedFeedsPrefV2","items":[` + strings.Join(feeds, ",") + `]}`},
		{"app.bsky.actor.defs#adultContentPref", `{"$type":"app.bsky.actor.defs#adultContentPref","enabled":false}`},
		{"app.bsky.actor.defs#contentLabelPref", `{"$type":"app.bsky.actor.defs#contentLabelPref","label":"graphic-media","visibility":"warn"}`},
		{"app.bsky.actor.defs#threadViewPref", `{"$type":"app.bsky.actor.defs#threadViewPref","sort":"hotness"}`},
		{"app.bsky.actor.defs#bskyAppStatePref", `{"$type":"app.bsky.actor.defs#bskyAppStatePref","nuxs":[{"id":"NeueTypography","completed":true},{"id":"ExploreInterests","completed":true}]}`},
	}
}

func encodePreferences(ps []preference) []byte {
	values := make([]string, len(ps))
	for i, p := range ps {
		values[i] = p.value
	}
	return []byte(`{"preferences":[` + strings.Join(values, ",") + `]}`)
}

// scryptHash hashes a password as the reference PDS does.
func scryptHash(password string) (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	salt := hex.EncodeToString(raw)
	h, err := scrypt.Key([]byte(password), []byte(salt), 1<<14, 8, 1, 64)
	return salt + ":" + hex.EncodeToString(h), err
}

// byAge are the accounts in the order in which they were made.
func (m *model) byAge() []*account {
	out := make([]*account, len(m.accts))
	for i := range m.accts {
		out[i] = &m.accts[i]
	}
	slices.SortFunc(out, func(a, b *account) int { return int(min(max(a.createdAt()-b.createdAt(), -1), 1)) })
	return out
}

var rawURL = base64.RawURLEncoding

// tokens are one session of an account.
type tokens struct{ access, refresh, session, jti string }

// cocoonSigner signs session tokens as server/session.go does.
type cocoonSigner struct {
	key *ecdsa.PrivateKey
	kid string
	did string
}

func newCocoonSigner(state, did string) (*cocoonSigner, error) {
	b, err := os.ReadFile(filepath.Join(state, "keys", "jwk.key"))
	if err != nil {
		return nil, err
	}
	k, err := helpers.ParseJWKFromBytes(b)
	if err != nil {
		return nil, err
	}
	s := &cocoonSigner{key: &ecdsa.PrivateKey{}, kid: k.KeyID(), did: did}
	if s.kid == "" {
		return nil, fmt.Errorf("the JWK has no kid")
	}
	return s, k.Raw(s.key)
}

func (s *cocoonSigner) session(a *account, now time.Time) (tokens, error) {
	return s.sessionWith(tokens{session: uuid.NewString(), jti: uuid.NewString()}, a, now)
}

func (s *cocoonSigner) sessionWith(t tokens, a *account, now time.Time) (tokens, error) {
	claims := jwt.MapClaims{"scope": "com.atproto.access", "aud": s.did, "sub": a.did, "iat": now.Unix(), "exp": now.Add(tokenLifetime).Unix(), "sid": t.session}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["kid"] = s.kid
	var err error
	if t.access, err = tok.SignedString(s.key); err != nil {
		return t, err
	}
	claims["scope"], claims["jti"] = "com.atproto.refresh", t.jti
	t.refresh, err = jwt.NewWithClaims(jwt.SigningMethodES256, claims).SignedString(s.key)
	return t, err
}

// refSession makes tokens as the reference's account-manager/helpers/auth.ts.
func refSession(secret []byte, aud string, a *account, now time.Time) (tokens, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return tokens{}, err
	}
	return refSessionWith(base64.RawStdEncoding.EncodeToString(raw), secret, aud, a, now)
}

func refSessionWith(jti string, secret []byte, aud string, a *account, now time.Time) (tokens, error) {
	t := tokens{jti: jti}
	claims := jwt.MapClaims{"scope": "com.atproto.access", "aud": aud, "sub": a.did, "iat": now.Unix(), "exp": now.Add(tokenLifetime).Unix()}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tok.Header["typ"] = "at+jwt"
	var err error
	if t.access, err = tok.SignedString(secret); err != nil {
		return t, err
	}
	claims["scope"], claims["jti"] = "com.atproto.refresh", t.jti
	tok = jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tok.Header["typ"] = "refresh+jwt"
	t.refresh, err = tok.SignedString(secret)
	return t, err
}

// directory writes the PLC directory's log for one server, and gives each DID
// document to doc.
func (m *model) directory(path, endpoint string, rotation *crypto.K256PrivateKey, doc func(a *account, doc string) error) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriterSize(f, 1<<20)
	for _, a := range m.byAge() {
		atproto, kem := m.signingKey(a).PublicKey(), m.kemKey(a).PublicKey()
		op := &plc.Operation{
			Type:                "plc_operation",
			VerificationMethods: map[string]string{"atproto": atproto.DIDKey(), "atproto_kem": kem.DIDKey()},
			RotationKeys:        []string{rotation.PublicKey().DIDKey()},
			AlsoKnownAs:         []string{"at://" + a.handle},
			Services:            map[string]identity.OperationService{"atproto_pds": {Type: "AtprotoPersonalDataServer", Endpoint: endpoint}},
		}
		b, err := op.MarshalCBOR()
		if err != nil {
			return err
		}
		sig, err := rotation.HashAndSign(b)
		if err != nil {
			return err
		}
		op.Sig = base64.RawURLEncoding.EncodeToString(sig)
		cid, err := op.CID()
		if err != nil {
			return err
		}
		line, err := json.Marshal(map[string]any{"did": a.did, "operation": op, "cid": cid, "createdAt": time.UnixMicro(a.createdAt()).UTC().Format(time.RFC3339Nano)})
		if err != nil {
			return err
		}
		if _, err := w.Write(append(line, '\n')); err != nil {
			return err
		}
		if doc == nil {
			continue
		}
		if err := doc(a, fmt.Sprintf(`{"@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/multikey/v1","https://w3id.org/security/suites/secp256k1-2019/v1"],"id":%q,"alsoKnownAs":[%q],"verificationMethod":[{"id":%q,"type":"Multikey","controller":%q,"publicKeyMultibase":%q},{"id":%q,"type":"Multikey","controller":%q,"publicKeyMultibase":%q}],"service":[{"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":%q}]}`,
			a.did, "at://"+a.handle, a.did+"#atproto", a.did, atproto.Multibase(), a.did+"#atproto_kem", a.did, kem.Multibase(), endpoint)); err != nil {
			return err
		}
	}
	return w.Flush()
}

// refAccounts fills the reference's account.sqlite and did_cache.sqlite, and
// writes its directory and its seed file.
func (m *model) refAccounts(state string, outcomes []*outcome) error {
	secret, err := os.ReadFile(filepath.Join(state, "session.secret"))
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(state, "keys", "rotation.hex"))
	if err != nil {
		return err
	}
	if raw, err = hex.DecodeString(strings.TrimSpace(string(raw))); err != nil {
		return err
	}
	rotation, err := crypto.ParsePrivateK256(raw)
	if err != nil {
		return err
	}
	hash, err := scryptHash(accountPassword)
	if err != nil {
		return err
	}
	db, err := openDatabase(filepath.Join(state, "data", "account.sqlite"), 1<<20)
	if err != nil {
		return err
	}
	for _, a := range m.byAge() {
		created, o := iso(a.createdAt()), outcomes[a.idx]
		if err := db.exec(insert("actor", "did", "handle", "createdAt", "kemKeyState"), a.did, a.handle, created, "published"); err != nil {
			return err
		}
		if err := db.exec(insert("account", "did", "email", "passwordScrypt", "emailConfirmedAt", "invitesDisabled"), a.did, a.email(), hash, created, int64(0)); err != nil {
			return err
		}
		if err := db.exec(insert("repo_root", "did", "cid", "rev", "indexedAt"), a.did, o.root.String(), o.rev, created); err != nil {
			return err
		}
	}
	if err := db.exec(`UPDATE spaces_migration_stats SET total=?, "storesMigrated"=?, "keysPublished"=?`, int64(len(m.accts)), int64(len(m.accts)), int64(len(m.accts))); err != nil {
		return err
	}
	all := make([]tokens, len(m.accts))
	for _, i := range m.byLogin() {
		a := &m.accts[i]
		if all[i], err = refSession([]byte(strings.TrimSpace(string(secret))), refServiceDID, a, m.Now); err != nil {
			return err
		}
		if err := db.exec(insert("refresh_token", "id", "did", "expiresAt"), all[i].jti, a.did, m.Now.Add(tokenLifetime).UTC().Format("2006-01-02T15:04:05.000Z")); err != nil {
			return err
		}
	}
	if err := db.close(); err != nil {
		return err
	}
	cache, err := openDatabase(filepath.Join(state, "data", "did_cache.sqlite"), 1<<20)
	if err != nil {
		return err
	}
	// It would look up documents again after an hour, and wait for them after a
	// day. The snapshot will be older, so they are from the future.
	updated := m.Now.Add(tokenLifetime).UnixMilli()
	if err := m.directory(filepath.Join(state, "plc-ops.jsonl"), refEndpoint, rotation, func(a *account, doc string) error {
		return cache.exec(insert("did_doc", "did", "doc", "updatedAt"), a.did, doc, updated)
	}); err != nil {
		return err
	}
	if err := cache.close(); err != nil {
		return err
	}
	return m.seedFile(filepath.Join(state, "seed.json"), all, outcomes)
}

// byLogin is the order in which the accounts last signed in: any.
func (m *model) byLogin() []int32 {
	out := slices.Clone(m.byFame)
	slices.SortFunc(out, func(a, b int32) int {
		return cmpUint(mix(m.Seed, uint64(a), saltSample), mix(m.Seed, uint64(b), saltSample))
	})
	return out
}

func cmpUint(a, b uint64) int {
	if a < b {
		return -1
	}
	return 1
}

// cocoonAccounts adds the sessions, and writes the directory and seed file.
func (m *model) cocoonAccounts(state string, db *database, outcomes []*outcome) error {
	raw, err := os.ReadFile(filepath.Join(state, "keys", "rotation.key"))
	if err != nil {
		return err
	}
	rotation, err := crypto.ParsePrivateK256(raw)
	if err != nil {
		return err
	}
	signer, err := newCocoonSigner(state, cocoonServiceDID)
	if err != nil {
		return err
	}
	all := make([]tokens, len(m.accts))
	now, expires := sqliteTime(m.now), sqliteTime(m.Now.Add(tokenLifetime).UnixMicro())
	for _, i := range m.byLogin() {
		a := &m.accts[i]
		if all[i], err = signer.session(a, m.Now); err != nil {
			return err
		}
		if err := db.exec(insertSession, all[i].session, a.did, a.sessionVersion(), "com.atproto.access", int64(0), now, expires); err != nil {
			return err
		}
		if err := db.exec(insertRefresh, all[i].jti, all[i].session, a.did, now, expires); err != nil {
			return err
		}
	}
	if err := m.directory(filepath.Join(state, "plc-ops.jsonl"), cocoonEndpoint, rotation, nil); err != nil {
		return err
	}
	return m.seedFile(filepath.Join(state, "seed.json"), all, outcomes)
}

func (m *model) seedFile(path string, all []tokens, outcomes []*outcome) error {
	seed := &pclient.Seed{Blobs: map[string][]string{}}
	for i := range m.accts {
		a, o := &m.accts[i], outcomes[i]
		kind := "normal"
		if o.records >= m.BigFrom {
			kind = "big"
		}
		seed.Accounts = append(seed.Accounts, &pclient.Account{
			DID: a.did, Handle: a.handle, Password: accountPassword, Kind: kind, Records: o.records,
			Weight: a.weight, AccessJwt: all[i].access, Refresh: all[i].refresh, Sample: o.sample,
		})
		if len(o.blobs) > 0 {
			seed.Blobs[a.did] = o.blobs
		}
	}
	return seed.Save(path)
}
