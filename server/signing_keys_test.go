package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/models"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/jcalabro/atmos/mst"
)

func newSigningKey(t testing.TB) *atcrypto.K256PrivateKey {
	t.Helper()
	key, err := atcrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// has returns the key that is in memory for did, in either half, and whether
// there is an entry.
func (k *signingKeys) has(did string) (key *atcrypto.K256PrivateKey, entry bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, half := range []map[string]*atcrypto.K256PrivateKey{k.recent, k.older} {
		if found, ok := half[did]; ok {
			key, entry = cmp.Or(key, found), true
		}
	}
	return key, entry
}

func (k *signingKeys) size() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.recent) + len(k.older)
}

// checkServiceToken checks a token's signature, in its strict low-S form, and
// returns its jti.
func checkServiceToken(t testing.TB, token string, key atcrypto.PublicKey) string {
	t.Helper()
	input, sig, _ := cutLast(token, ".")
	raw, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || len(raw) != 64 {
		t.Fatalf("a signature of %d bytes: %v", len(raw), err)
	}
	if key.HashAndVerify([]byte(input), raw) != nil {
		t.Error("the token isn't signed with the account's key, or not in the low-S form")
	}
	// The strict check above says so, too, but here it doesn't depend on the
	// library's idea of low.
	half, _ := new(big.Int).SetString("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0", 16)
	if new(big.Int).SetBytes(raw[32:]).Cmp(half) > 0 {
		t.Error("the token's signature has a high S")
	}
	_, claims, _ := strings.Cut(input, ".")
	payload, err := base64.RawURLEncoding.DecodeString(claims)
	if err != nil {
		t.Fatal(err)
	}
	var c struct{ Jti string }
	if err := json.Unmarshal(payload, &c); err != nil || c.Jti == "" {
		t.Errorf("a token without a jti: %v", err)
	}
	return c.Jti
}

func cutLast(s, sep string) (before, after string, ok bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

func setSigningKey(t testing.TB, s *Server, did string, key *atcrypto.K256PrivateKey) {
	t.Helper()
	if err := s.db.Exec(context.Background(), "UPDATE repos SET signing_key = ? WHERE did = ?", nil, key.Bytes(), did).Error; err != nil {
		t.Error(err)
	}
}

func TestSigningKeysRemembersParsedKey(t *testing.T) {
	var keys signingKeys
	raw := newSigningKey(t).Bytes()
	first, err := keys.of("did:plc:a", raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Bytes(), raw) {
		t.Error("another key than the one asked for")
	}
	if again, err := keys.of("did:plc:a", bytes.Clone(raw)); err != nil || again != first {
		t.Errorf("the key was parsed again: %v", err)
	}
	// Another account with the same key, as after a move under a new DID.
	if other, err := keys.of("did:plc:b", raw); err != nil || !bytes.Equal(other.Bytes(), raw) {
		t.Errorf("another account with the same key: %v", err)
	}
}

func TestSigningKeysOfChangedKey(t *testing.T) {
	var keys signingKeys
	before, after := newSigningKey(t).Bytes(), newSigningKey(t).Bytes()
	old, err := keys.of("did:plc:a", before)
	if err != nil {
		t.Fatal(err)
	}
	got, err := keys.of("did:plc:a", after)
	if err != nil || !bytes.Equal(got.Bytes(), after) {
		t.Fatalf("after the key changed: not the new one, %v", err)
	}
	if kept, _ := keys.has("did:plc:a"); kept == old || keys.size() != 1 {
		t.Error("the old key is still remembered")
	}

	// A key that can't be read is refused, and the last good one isn't kept.
	bad := bytes.Repeat([]byte{0xff}, 32) // above the curve's order
	for _, raw := range [][]byte{bad, nil, after[:31], append(bytes.Clone(after), 0)} {
		if _, err := keys.of("did:plc:a", after); err != nil {
			t.Fatal(err)
		}
		key, err := keys.of("did:plc:a", raw)
		if err == nil || key != nil {
			t.Fatalf("a bad key of %d bytes was taken", len(raw))
		}
		if keys.size() != 0 {
			t.Errorf("the key before a bad one of %d bytes is still remembered", len(raw))
		}
	}
	// The same for one that hasn't been used for a while.
	if _, err := keys.of("did:plc:a", after); err != nil {
		t.Fatal(err)
	}
	keys.turn()
	if _, err := keys.of("did:plc:a", bad); err == nil || keys.size() != 0 {
		t.Errorf("after a while: %d keys remembered, error %v", keys.size(), err)
	}
}

func TestSigningKeysForgetOneNotUsedLately(t *testing.T) {
	var keys signingKeys
	if _, err := keys.of("did:plc:a", newSigningKey(t).Bytes()); err != nil {
		t.Fatal(err)
	}
	keys.turn()
	keys.forget("did:plc:a")
	if key, _ := keys.has("did:plc:a"); key != nil {
		t.Error("the key is still in memory")
	}
}

func TestSigningKeysForget(t *testing.T) {
	var keys signingKeys
	raw, other := newSigningKey(t).Bytes(), newSigningKey(t).Bytes()
	for _, did := range []string{"did:plc:a", "did:plc:b"} {
		if _, err := keys.of(did, raw); err != nil {
			t.Fatal(err)
		}
	}
	keys.forget("did:plc:a")
	if key, _ := keys.has("did:plc:a"); key != nil {
		t.Error("the key is still remembered")
	}
	// A request that read the account before it was deleted still signs, as
	// ever, but its key isn't remembered again.
	for _, late := range [][]byte{raw, other, raw} {
		if key, err := keys.of("did:plc:a", late); err != nil || !bytes.Equal(key.Bytes(), late) {
			t.Fatalf("a late request got no key: %v", err)
		}
		if key, _ := keys.has("did:plc:a"); key != nil {
			t.Fatal("a late request had the key remembered again")
		}
	}
	if key, _ := keys.has("did:plc:b"); key == nil {
		t.Error("another account's key was forgotten")
	}
	keys.turn() // one that is later still, some minutes
	if _, err := keys.of("did:plc:a", raw); err != nil {
		t.Fatal(err)
	}
	if key, _ := keys.has("did:plc:a"); key != nil {
		t.Error("a request that came minutes later had the key remembered again")
	}
}

// A key that isn't used any more goes by itself, on an idle server too.
func TestSigningKeysGoWithTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var keys signingKeys
		used, unused := newSigningKey(t).Bytes(), newSigningKey(t).Bytes()
		if _, err := keys.of("did:plc:unused", unused); err != nil {
			t.Fatal(err)
		}
		first, err := keys.of("did:plc:used", used)
		if err != nil {
			t.Fatal(err)
		}
		keys.forget("did:plc:gone")
		// All that time one account signs every minute.
		for elapsed := time.Duration(0); elapsed < 3*signingKeyIdle; elapsed += time.Minute {
			if key, _ := keys.has("did:plc:unused"); key == nil && elapsed < signingKeyIdle {
				t.Fatalf("a key was forgotten %s after its use", elapsed)
			} else if key != nil && elapsed > 2*signingKeyIdle {
				t.Fatalf("a key is still remembered %s after its use", elapsed)
			}
			if _, marked := keys.has("did:plc:gone"); !marked && elapsed < signingKeyIdle {
				t.Fatalf("%s after its deletion an account's key could be remembered again", elapsed)
			}
			if key, err := keys.of("did:plc:used", used); err != nil || key != first {
				t.Fatalf("a key in use was parsed again after %s: %v", elapsed, err)
			}
			time.Sleep(time.Minute)
			synctest.Wait()
		}
		time.Sleep(2 * signingKeyIdle)
		synctest.Wait()
		if n := keys.size(); n != 0 {
			t.Errorf("%d entries left on an idle server", n)
		}
		// And it starts again.
		if _, err := keys.of("did:plc:used", used); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2*signingKeyIdle + time.Second)
		synctest.Wait()
		if n := keys.size(); n != 0 {
			t.Errorf("%d entries left the second time", n)
		}
	})
}

func TestSigningKeysAreBounded(t *testing.T) {
	var keys signingKeys
	raw := newSigningKey(t).Bytes()
	busy, err := keys.of("did:plc:busy", raw)
	if err != nil {
		t.Fatal(err)
	}
	// Marks count as well: they go through the same place.
	for i := range 3 * signingKeysMax {
		keys.forget(fmt.Sprint("did:plc:", i))
		if i%(signingKeysMax/8) == 0 {
			if key, err := keys.of("did:plc:busy", raw); err != nil || key != busy {
				t.Fatalf("a key in use was pushed out by entry %d: %v", i, err)
			}
			if n := keys.size(); n > signingKeysMax {
				t.Fatalf("%d entries", n)
			}
		}
	}
}

// Nothing that prints the keys, or anything that has them, shows one.
func TestSigningKeysAreNotPrinted(t *testing.T) {
	var keys signingKeys
	raw := newSigningKey(t).Bytes()
	if _, err := keys.of("did:plc:a", raw); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X", "%p"} {
		fmt.Fprintf(&out, verb+"\n", &keys)
	}
	out.WriteString(keys.String())
	slog.New(slog.NewJSONHandler(&out, nil)).Info("x", "keys", &keys)
	slog.New(slog.NewTextHandler(&out, nil)).Info("x", "keys", &keys)
	// The raw key is refused with a word too many, and one that is too high.
	high := bytes.Clone(raw)
	copy(high, bytes.Repeat([]byte{0xff}, 16))
	for _, bad := range [][]byte{append(bytes.Clone(raw), 1), high} {
		_, err := keys.of("did:plc:a", bad)
		if err == nil {
			t.Fatal("a bad key was taken")
		}
		fmt.Fprintf(&out, "%v %+v %#v\n", err, err, err)
	}
	tail := raw[16:] // what all of them have
	list := strings.Trim(fmt.Sprint(tail), "[]")
	for name, secret := range map[string]string{
		"hex": hex.EncodeToString(tail), "decimal": list, "a number": new(big.Int).SetBytes(raw).String(),
		"base64": base64.StdEncoding.EncodeToString(raw)[24:40], "itself": string(tail),
	} {
		if strings.Contains(strings.ToLower(out.String()), strings.ToLower(secret)) {
			t.Errorf("printed the key as %s", name)
		}
	}
	if strings.Contains(out.String(), "did:plc:a") {
		t.Error("printed whose keys these are")
	}
}

// Requests that sign with one entry at once each get a good token of their own.
func TestServiceTokensSignedAtOnce(t *testing.T) {
	s, acct := endpointTestServer(t)
	repo := mustRepoActor(t, s, acct.Did)
	key, err := atcrypto.ParsePrivateK256(repo.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	var jtis sync.Map
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 25 {
				token, err := s.mintServiceToken(signerOf(repo), "did:web:api.example.com", "app.bsky.feed.getTimeline")
				if err != nil {
					t.Error(err)
					return
				}
				if jti := checkServiceToken(t, token, key.PublicKey()); jti != "" {
					if _, twice := jtis.LoadOrStore(jti, true); twice {
						t.Error("two tokens with one jti")
					}
				}
			}
		})
	}
	wg.Wait()
	if s.signingKeys.size() != 1 {
		t.Errorf("%d entries for one account", s.signingKeys.size())
	}
}

// signThings are what an account's key signs for a request, from the account's
// row on. Each returns what it signed and the signature.
type signThing struct {
	name string
	sign func(t *testing.T) (content, sig []byte)
}

func thingsSigned(s *Server, did string) []signThing {
	return []signThing{
		{"service token", func(t *testing.T) ([]byte, []byte) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest("GET", "/xrpc/com.atproto.server.getServiceAuth?aud=did:web:api.example.com&lxm=app.bsky.feed.getTimeline", nil)
			c := s.echo.NewContext(r, w)
			c.Set("repo", mustRepoActor(t, s, did)) // as authentication reads it
			c.Set("credentialKind", credentialLegacyAccess)
			if err := s.handleServerGetServiceAuth(c); err != nil {
				t.Error(err)
				return nil, nil
			}
			var out struct{ Token string }
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Token == "" {
				t.Errorf("no token: %d %v", w.Code, err)
				return nil, nil
			}
			input, sig, _ := cutLast(out.Token, ".")
			raw, err := base64.RawURLEncoding.DecodeString(sig)
			if err != nil {
				t.Error(err)
			}
			return []byte(input), raw
		}},
		{"commit", func(t *testing.T) ([]byte, []byte) {
			return commitSigned(t, s, mustRepoActor(t, s, did).Repo)
		}},
	}
}

// commitSigned makes a commit for a request that has read the account as repo.
func commitSigned(t *testing.T, s *Server, repo models.Repo) (content, sig []byte) {
	// The commit after it removes a commit's block, so if another one comes
	// before this has read it, there is nothing to see here.
	for range 1000 {
		record := MarshalableMap{"$type": "app.bsky.feed.post", "text": "hi", "createdAt": time.Now().UTC().Format(time.RFC3339Nano)}
		_, commit, err := s.repoman.applyWritesMode(context.Background(), repo, []Op{{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Record: &record}}, nil, nil, false)
		if err != nil {
			t.Error(err)
			return nil, nil
		}
		c, err := repocore.ReadCommit(s.getBlockstore(context.Background(), repo.Did), mustCID(t, commit.Cid))
		if errors.Is(err, mst.ErrBlockNotFound) {
			continue
		}
		if err != nil {
			t.Error(err)
			return nil, nil
		}
		content, err := c.UnsignedBytes()
		if err != nil {
			t.Error(err)
		}
		return content, c.Sig
	}
	t.Error("every commit was gone before it could be read")
	return nil, nil
}

func signingTestServer(t *testing.T) (*Server, *testAccount) {
	s, acct := endpointTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	return s, acct
}

// After an account's key has changed nothing is signed with the one before,
// though that is still remembered.
func TestNothingIsSignedWithAChangedKey(t *testing.T) {
	s, acct := signingTestServer(t)
	for _, thing := range thingsSigned(s, acct.Did) {
		t.Run(thing.name, func(t *testing.T) {
			for range 3 {
				before := newSigningKey(t)
				setSigningKey(t, s, acct.Did, before)
				content, sig := thing.sign(t)
				if before.PublicKey().HashAndVerify(content, sig) != nil {
					t.Error("not signed with the account's key")
				}
				if key, _ := s.signingKeys.has(acct.Did); key == nil || !bytes.Equal(key.Bytes(), before.Bytes()) {
					t.Fatal("the key isn't remembered, so this tests nothing")
				}
				after := newSigningKey(t)
				setSigningKey(t, s, acct.Did, after)
				content, sig = thing.sign(t)
				if after.PublicKey().HashAndVerify(content, sig) != nil {
					t.Error("signed with the key from before the change")
				}
				if key, _ := s.signingKeys.has(acct.Did); key == nil || !bytes.Equal(key.Bytes(), after.Bytes()) {
					t.Error("the key from before the change is still remembered")
				}
			}
		})
	}
}

// A commit goes by the account as it is once it has the repository's lock, not as
// its request read it.
func TestCommitOfRequestFromBeforeAKeyChange(t *testing.T) {
	s, acct := signingTestServer(t)
	request := mustRepoActor(t, s, acct.Did)
	if _, err := s.mintServiceToken(signerOf(request), "did:web:api.example.com", "app.bsky.feed.getTimeline"); err != nil {
		t.Fatal(err) // which remembers the old key
	}
	after := newSigningKey(t)
	setSigningKey(t, s, acct.Did, after)
	content, sig := commitSigned(t, s, request.Repo)
	if after.PublicKey().HashAndVerify(content, sig) != nil {
		t.Error("signed with the key that the request had read")
	}
}

// The key changes while requests sign. What one signs is signed with a key that
// the account had at some time during the request, never with one from before.
func TestSigningWhileTheKeyChanges(t *testing.T) {
	s, acct := signingTestServer(t)
	for _, thing := range thingsSigned(s, acct.Did) {
		t.Run(thing.name, func(t *testing.T) {
			const changes = 25
			keys := make([]*atcrypto.K256PrivateKey, changes+1)
			for i := range keys {
				keys[i] = newSigningKey(t)
			}
			setSigningKey(t, s, acct.Did, keys[0])
			// A key may be read from when its change begins, and the one before
			// no longer once it is done.
			var begun, done atomic.Int64
			var signed [changes + 1]atomic.Int64
			var wg sync.WaitGroup
			for range 6 {
				wg.Go(func() {
					for last := false; !last; {
						last = done.Load() == changes
						from := done.Load()
						content, sig := thing.sign(t)
						to := begun.Load()
						if content == nil {
							return
						}
						found := int64(-1)
						for i := range keys {
							if keys[i].PublicKey().HashAndVerify(content, sig) == nil {
								found = int64(i)
							}
						}
						if found < from || found > to {
							t.Errorf("signed with key %d, but the account had keys %d to %d", found, from, to)
							return
						}
						signed[found].Add(1)
					}
				})
			}
			for i := 1; i <= changes; i++ {
				for tries := 0; signed[i-1].Load() == 0 && tries < 2000; tries++ {
					time.Sleep(time.Millisecond)
				}
				begun.Store(int64(i))
				setSigningKey(t, s, acct.Did, keys[i])
				done.Store(int64(i))
			}
			wg.Wait()
			used := 0
			for i := range signed {
				if signed[i].Load() > 0 {
					used++
				}
			}
			if used < changes/2 {
				t.Errorf("only %d of %d keys signed anything", used, len(keys))
			}
			if key, _ := s.signingKeys.has(acct.Did); key == nil || !bytes.Equal(key.Bytes(), keys[changes].Bytes()) {
				t.Error("the last key isn't the one remembered")
			}
		})
	}
}

// Deleting an account forgets its key at once, also while others sign with it.
func TestDeletedAccountsKeyIsForgotten(t *testing.T) {
	for name, allowed := range map[string]func(*models.Repo) error{
		"by an admin": nil, "by its owner": func(*models.Repo) error { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			s, acct := signingTestServer(t)
			mustExec(t, s, "UPDATE repos SET account_delete_code = 'code' WHERE did = ?", acct.Did)
			for _, thing := range thingsSigned(s, acct.Did) {
				thing.sign(t)
			}
			repo := mustRepoActor(t, s, acct.Did)
			if key, _ := s.signingKeys.has(acct.Did); key == nil {
				t.Fatal("the key isn't remembered, so this tests nothing")
			}
			var deleted atomic.Bool
			var wg sync.WaitGroup
			for range 4 {
				wg.Go(func() { // requests that read the account before
					for after := 0; after < 20; {
						if deleted.Load() {
							after++
						}
						if _, err := s.mintServiceToken(signerOf(repo), "did:web:api.example.com", "app.bsky.feed.getTimeline"); err != nil {
							t.Error(err)
							return
						}
					}
				})
			}
			err := s.deleteAccount(context.Background(), acct.Did, allowed)
			if key, _ := s.signingKeys.has(acct.Did); key != nil {
				t.Error("the key is still remembered when the deletion returns")
			}
			deleted.Store(true)
			wg.Wait()
			if err != nil {
				t.Fatal(err)
			}
			if key, _ := s.signingKeys.has(acct.Did); key != nil {
				t.Error("a request from before the deletion had the key remembered again")
			}
		})
	}
	t.Run("not if it was refused", func(t *testing.T) {
		s, acct := signingTestServer(t)
		repo := mustRepoActor(t, s, acct.Did)
		if _, err := s.mintServiceToken(signerOf(repo), "did:web:api.example.com", "app.bsky.feed.getTimeline"); err != nil {
			t.Fatal(err)
		}
		no := errors.New("no")
		if err := s.deleteAccount(context.Background(), acct.Did, func(*models.Repo) error { return no }); !errors.Is(err, no) {
			t.Fatalf("got %v", err)
		}
		if key, _ := s.signingKeys.has(acct.Did); key == nil {
			t.Error("the key of an account that wasn't deleted was forgotten")
		}
	})
}

func BenchmarkServiceToken(b *testing.B) {
	key, err := atcrypto.GenerateK256()
	if err != nil {
		b.Fatal(err)
	}
	repo := &models.RepoActor{Repo: models.Repo{Did: "did:plc:abcdefghijklmnopqrstuvwx", SigningKey: key.Bytes()}}
	s := &Server{}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := s.mintServiceToken(signerOf(repo), "did:web:api.bsky.app", "app.bsky.feed.getTimeline"); err != nil {
			b.Fatal(err)
		}
	}
}
