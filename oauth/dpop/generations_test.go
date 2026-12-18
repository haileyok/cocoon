package dpop

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/haileyok/cocoon/oauth/constants"
)

// A proof is checked first and recorded later. One that is used already must not get
// through because it was checked just before its time ended and recorded after.
func TestReplayCheckedInTimeAndRecordedTooLate(t *testing.T) {
	for _, tt := range []struct {
		name    string
		iat     time.Duration // from the first use
		between time.Duration // from the first use to the second check
		want    error
	}{
		// The nonce of a proof made now lasts two to three minutes, its iat three.
		{"the nonce ends", 0, 2*time.Minute - time.Second, ErrUseDpopNonce},
		{"the iat gets too old", -maxProofAge + time.Minute, time.Minute, ErrProofReplayed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dm := NewManager(ManagerArgs{Hostname: "pds.example.com"})
			// The last second of a minute: the next one begins another generation.
			clock := &fakeClock{t: time.Unix(1_700_000_040, 0).Add(-time.Second)}
			clock.drive(dm)
			h := newTestProofSigner(t).header(t, dm, clock.t.Add(tt.iat))
			check := func() *Proof {
				t.Helper()
				p, err := dm.CheckProof(http.MethodPost, "/oauth/par", h, nil)
				if err != nil {
					t.Fatal(err)
				}
				return p
			}
			if err := dm.ConsumeResourceProof(check(), "did:plc:a"); err != nil {
				t.Fatal(err)
			}
			clock.advance(tt.between)
			again := check()
			clock.advance(3 * time.Second)
			if _, err := dm.CheckProof(http.MethodPost, "/oauth/par", h, nil); err == nil {
				t.Fatal("the proof is still accepted: this test doesn't show what it should")
			}
			// Another request drops what has ended.
			if err := dm.ConsumeResourceProof(&Proof{JTI: "other"}, "did:plc:b"); err != nil {
				t.Fatal(err)
			}
			if err := dm.ConsumeResourceProof(again, "did:plc:a"); !errors.Is(err, tt.want) {
				t.Fatalf("a used proof, checked just in time and recorded 3 s later: %v, want %v", err, tt.want)
			}
		})
	}
}

// A proof that a client uses, and what the old cache and the new one need of it.
type modelProof struct {
	*Proof
	nonce   string
	iat     int64
	account string
}

// check does what CheckProof does with the nonce and the times.
func (p *modelProof) check(dm *Manager) bool {
	gen, ok := dm.nonce.Check(p.nonce)
	if !ok || dm.checkTimes(map[string]any{"iat": float64(p.iat)}) != nil {
		return false
	}
	p.nonceGen = gen
	return true
}

// Whatever happens in whatever order: a proof that was used is never let through
// again, nothing is refused as a replay that isn't one, and what the cache
// refused as a replay before entries went by generations is still refused for as long
// as the first proof with that jti would be accepted.
func TestReplayCacheAgainstOld(t *testing.T) {
	for _, limits := range []ReplayLimits{{}, {Max: 30, MaxPerNamespace: 5}} { // the second is soon full
		var recorded, replays, late, full, old401 int
		for seed := range uint64(60) {
			rng := rand.New(rand.NewPCG(seed, uint64(limits.Max)))
			dm := NewManager(ManagerArgs{ResourceProofLimits: limits, Logger: slog.New(slog.DiscardHandler)})
			clock := &fakeClock{t: time.Unix(1_700_000_000+rng.Int64N(60), rng.Int64N(1e9))}
			clock.drive(dm)
			old := newOldReplayCache(ReplayLimits{Max: 1 << 30, MaxPerNamespace: 1 << 30})
			old.now = clock.now

			var made []*modelProof
			nonces := []string{dm.NextNonce()}
			first := map[string]*modelProof{} // by jti, the last that was recorded
			used := map[*modelProof]bool{}
			for range 3000 {
				if rng.IntN(20) == 0 {
					clock.advance(time.Duration(rng.Int64N(int64(70 * time.Second))))
					nonces = append(nonces, dm.NextNonce())
				} else {
					clock.advance(time.Duration(rng.Int64N(int64(100 * time.Millisecond))))
				}
				var p *modelProof
				if len(made) > 0 && rng.IntN(3) == 0 {
					p = made[len(made)-1-rng.IntN(min(len(made), 1000))]
				} else {
					jti := fmt.Sprint(len(made))
					if len(made) > 0 && rng.IntN(20) == 0 {
						jti = made[rng.IntN(len(made))].JTI // another proof with a used jti
					}
					p = &modelProof{
						Proof:   &Proof{JTI: jti},
						nonce:   nonces[len(nonces)-1-rng.IntN(min(len(nonces), 3))],
						iat:     clock.t.Unix() + rng.Int64N(371) - 190,
						account: fmt.Sprint("did:plc:", rng.IntN(30)),
					}
					made = append(made, p)
				}
				if !p.check(dm) {
					continue
				}
				if rng.IntN(10) == 0 { // the request is slow
					clock.advance(time.Duration(rng.Int64N(int64(100 * time.Second))))
				}

				ttl := time.Unix(p.iat+int64(maxProofAge.Seconds())+1, 0).Sub(clock.t) + time.Second
				oldUnique, _ := old.Unique(0, p.account, p.JTI, ttl)
				f := first[p.JTI]
				firstAccepted := f != nil && f.check(dm)
				err := dm.ConsumeResourceProof(p.Proof, p.account)
				switch {
				case err == nil:
					recorded++
					if used[p] {
						t.Fatalf("seed %d: a proof was let through twice", seed)
					}
					if firstAccepted {
						t.Fatalf("seed %d: another proof with the jti of one that is still accepted (the old cache: unique %v)", seed, oldUnique)
					}
					used[p], first[p.JTI] = true, p
				case errors.Is(err, ErrProofReplayed):
					replays++
					if f == nil {
						t.Fatalf("seed %d: refused as a replay, but the jti is new", seed)
					}
				case errors.Is(err, ErrUseDpopNonce):
					late++
					if p.check(dm) {
						t.Fatalf("seed %d: refused for a nonce that is accepted", seed)
					}
				case errors.Is(err, ErrReplayCacheFull):
					full++
				default:
					t.Fatal(err)
				}
				if !oldUnique && firstAccepted {
					old401++
					if !errors.Is(err, ErrProofReplayed) && !errors.Is(err, ErrUseDpopNonce) {
						t.Fatalf("seed %d: the old cache refused a replay, this one says %v", seed, err)
					}
				}
			}
		}
		t.Logf("at most %d: %d recorded, %d replays refused (the old cache refused %d of those whose first proof was still accepted), %d too late, %d for want of room", limits.Max, recorded, replays, old401, late, full)
		if recorded == 0 || replays == 0 || late == 0 || old401 == 0 || (limits.Max > 0) != (full > 0) {
			t.Fatal("the sequences don't cover everything")
		}
	}
}

// Requests that check and record the same few proofs while generations end all the time:
// each proof gets through once at most.
func TestReplayRace(t *testing.T) {
	dm := NewManager(ManagerArgs{NonceRotationInterval: 2 * time.Millisecond})
	end := time.Now().Add(500 * time.Millisecond)
	var through, late atomic.Int64
	for round := 0; time.Now().Before(end); round++ {
		nonce, uses := dm.NextNonce(), atomic.Int64{}
		var wg sync.WaitGroup
		for w := range 8 {
			wg.Go(func() {
				for {
					gen, ok := dm.nonce.Check(nonce)
					if !ok {
						return
					}
					if w%2 == 0 {
						time.Sleep(time.Duration(rand.Int64N(int64(3 * time.Millisecond))))
					}
					err := dm.ConsumeResourceProof(&Proof{JTI: fmt.Sprint(round), nonceGen: gen}, "did:plc:a")
					if err == nil {
						uses.Add(1)
						through.Add(1)
					} else if errors.Is(err, ErrUseDpopNonce) {
						late.Add(1)
					}
				}
			})
		}
		wg.Wait()
		if n := uses.Load(); n > 1 {
			t.Fatalf("a proof was let through %d times", n)
		}
	}
	if through.Load() == 0 || late.Load() == 0 {
		t.Fatalf("%d let through, %d too late: the race wasn't run", through.Load(), late.Load())
	}
}

// Nonces go by a clock that isn't set: when the system's is set back, no nonce is
// accepted again.
func TestNonceGenerations(t *testing.T) {
	n := NewNonce(NonceArgs{Secret: make([]byte, 32)})
	var at time.Duration
	n.start, n.elapsed = time.Unix(1_700_000_040, 0), func() time.Duration { return at }
	first := n.NextNonce()
	gen, ok := n.Check(first)
	if !ok || gen != 1_700_000_040/60+1 {
		t.Fatalf("the nonce handed out in the first minute: generation %d, %v", gen, ok)
	}
	for ; at < 10*time.Minute; at += time.Second {
		g, ok := n.Check(first)
		if ok != (at < 3*time.Minute) || ok && g != gen {
			t.Fatalf("after %v: generation %d, %v", at, g, ok)
		}
		if accepted := gen >= n.oldest(); accepted != ok {
			t.Fatalf("after %v: accepted %v, but remembered %v", at, ok, accepted)
		}
	}

	if d := NewNonce(NonceArgs{}).elapsed(); d < 0 || d > time.Minute {
		t.Fatalf("a new nonce has been running for %v", d)
	}
}

// The limit is one of memory, however many accounts there are: 500,000 that all make
// requests cost no more than 2,000.
func TestReplayCacheMemory(t *testing.T) {
	heap := func() int {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int(m.HeapAlloc)
	}
	const allowed = constants.ProofMemoryMin / 8 * 5
	for _, accounts := range []int{2000, 500_000} {
		dm := NewManager(ManagerArgs{ProofMemory: constants.ProofMemoryMin, Logger: slog.New(slog.DiscardHandler)})
		clock := &fakeClock{t: time.Unix(1_700_000_040, 0)}
		clock.drive(dm)
		before := heap()
		n, want := 0, (allowed-3*holderBytes)/replayEntryBytes
		for ; ; n++ {
			if n == want/3 || n == want*2/3 {
				clock.advance(time.Minute)
			}
			err := dm.ConsumeResourceProof(&Proof{JTI: fmt.Sprint(n)}, fmt.Sprint("did:plc:", n%accounts))
			if errors.Is(err, ErrReplayCacheFull) {
				break
			} else if err != nil {
				t.Fatal(err)
			}
		}
		took := heap() - before
		t.Logf("%d accounts: %d proofs in %d bytes, %.1f each, of %d allowed", accounts, n, took, float64(took)/float64(n), allowed)
		if took > allowed {
			t.Errorf("%d accounts: %d proofs take %d bytes, %d are allowed", accounts, n, took, allowed)
		}
		// An account that has some of its own may be refused a little sooner.
		if n < want*95/100 {
			t.Errorf("%d accounts: only %d proofs fit, want %d", accounts, n, want)
		}
		runtime.KeepAlive(dm)
	}
}

// Of 300,000 proofs, none is forgotten while its nonce is accepted, and each is once it
// isn't.
func TestReplayCacheForgetsNothing(t *testing.T) {
	dm := NewManager(ManagerArgs{Logger: slog.New(slog.DiscardHandler)})
	clock := &fakeClock{t: time.Unix(1_700_000_040, 0)}
	clock.drive(dm)
	var proofs []*Proof
	use := func(p *Proof) error { return dm.ConsumeResourceProof(p, "did:plc:"+p.JTI[len(p.JTI)-3:]) }
	for minute := range 4 {
		for range 100_000 {
			p := &Proof{JTI: fmt.Sprintf("%07d", len(proofs)), nonceGen: dm.nonce.oldest() + 2}
			if err := use(p); err != nil {
				t.Fatal(err)
			}
			proofs = append(proofs, p)
		}
		for i, p := range proofs {
			want := ErrProofReplayed
			if minute == 3 && i < 100_000 {
				want = errNonceMismatch
			}
			if err := use(p); !errors.Is(err, want) {
				t.Fatalf("minute %d, proof %d again: %v, want %v", minute, i, err, want)
			}
		}
		if n, want := dm.RecordedProofs(), min(len(proofs), 300_000); n != want {
			t.Fatalf("minute %d: %d proofs remembered, want %d", minute, n, want)
		}
		clock.advance(time.Minute)
	}
}

// 1,500 accounts that each have a little over half of what one may hold are served. Only
// one that shares all its counters with others is refused some, which is so for one of
// the 1,500 in about 8% of all runs.
func TestReplayCacheManyHeavyAccounts(t *testing.T) {
	const each = constants.TokenProofReplayPerAccount * 6 / 10
	dm := NewManager(ManagerArgs{ProofMemory: constants.ProofMemoryMax, Logger: slog.New(slog.DiscardHandler)})
	refused := map[int]int{}
	for i := range 1500 * each {
		if err := dm.ConsumeTokenProof(&Proof{JTI: fmt.Sprint(i)}, fmt.Sprint("did:plc:", i%1500)); err != nil {
			refused[i%1500]++
		}
	}
	if len(refused) > 3 {
		t.Errorf("%d accounts were refused some: %v", len(refused), refused)
	}
}

// An account's share is one for all generations.
func TestReplayCacheShareOverGenerations(t *testing.T) {
	dm := NewManager(ManagerArgs{Logger: slog.New(slog.DiscardHandler)})
	n := 0
	for ; ; n++ {
		err := dm.ConsumeResourceProof(&Proof{JTI: fmt.Sprint(n), nonceGen: dm.nonce.oldest() + int64(1+n%2)}, "did:plc:a")
		if errors.Is(err, ErrReplayCacheFull) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if n != constants.ResourceProofReplayPerAccount {
		t.Fatalf("an account that uses several nonces gets %d proofs, want %d", n, constants.ResourceProofReplayPerAccount)
	}
}

// A counter that an account shares with a greedy one doesn't matter while another one
// isn't shared, and an account is never counted too low.
func TestHolderCounts(t *testing.T) {
	c, true_ := new(holderCounts), map[uint64]uint32{}
	rng := rand.New(rand.NewPCG(1, 2))
	add := func(holder uint64, n uint32) {
		for row := range c {
			*c.at(row, holder) += n
		}
		true_[holder] += n
	}
	count := func(holder uint64) uint32 {
		n := *c.at(0, holder)
		for row := range c {
			n = min(n, *c.at(row, holder))
		}
		return n
	}
	for range 1000 {
		add(rng.Uint64(), 25_000)
	}
	if n := c.holders(); n < 950 || n > 1050 {
		t.Errorf("%d holders estimated, want about 1,000", n)
	}
	wrong := 0
	for range 100_000 {
		h := rng.Uint64()
		add(h, 1)
		if count(h) > 1000 {
			wrong++
		}
	}
	for h, n := range true_ {
		if count(h) < n {
			t.Fatalf("counted %d, has %d", count(h), n)
		}
	}
	t.Logf("%d of 100,000 accounts are taken for one of the 1,000 greedy ones", wrong)
	if wrong > 10 {
		t.Errorf("%d of 100,000 accounts are taken for a greedy one", wrong)
	}
}

// A proof that was used before a restart is refused after it. The same nonce isn't
// accepted then.
func TestProofUsedBeforeARestart(t *testing.T) {
	before := NewManager(ManagerArgs{Hostname: "pds.example.com"})
	h := newTestProofSigner(t).header(t, before, time.Now())
	p, err := before.CheckProof(http.MethodPost, "/oauth/par", h, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := before.ConsumeResourceProof(p, "did:plc:a"); err != nil {
		t.Fatal(err)
	}
	after := NewManager(ManagerArgs{Hostname: "pds.example.com"})
	if _, err := after.CheckProof(http.MethodPost, "/oauth/par", h, nil); !errors.Is(err, ErrUseDpopNonce) {
		t.Fatalf("a used proof after a restart: %v, want ErrUseDpopNonce", err)
	}
}

// Somebody without a login can't have the proofs of an account's requests refused, not
// even with jtis known in advance.
func TestParCannotUseUpAResourceJti(t *testing.T) {
	dm := NewManager(ManagerArgs{})
	if err := dm.ConsumeParProof(&Proof{JTI: "known"}, "http://localhost?x"); err != nil {
		t.Fatal(err)
	}
	if err := dm.ConsumeResourceProof(&Proof{JTI: "known"}, "did:plc:a"); err != nil {
		t.Fatalf("a jti that was used at PAR, for a request: %v", err)
	}
}

// Accounts that take all they can get leave room for the others, and one that is
// alone gets as much as ever.
func TestReplayCacheShares(t *testing.T) {
	use := func(dm *Manager, account string, most int) (n int) {
		for ; n < most; n++ {
			if err := dm.ConsumeResourceProof(&Proof{JTI: fmt.Sprint(account, " ", n)}, account); err != nil {
				return n
			}
		}
		return n
	}
	for _, tt := range []struct{ greedy, left int }{{1, 25_000}, {10, 25_000}, {100, 5_000}, {1000, 500}} {
		dm := NewManager(ManagerArgs{ProofMemory: constants.ProofMemoryMin, Logger: slog.New(slog.DiscardHandler)})
		clock := &fakeClock{t: time.Unix(1_700_000_040, 0)}
		clock.drive(dm)
		took := make([]int, tt.greedy)
		for more := true; more; { // in turns, 100 at a time
			more = false
			for i := range took {
				for range 100 {
					if dm.ConsumeResourceProof(&Proof{JTI: fmt.Sprint(i, "-", took[i])}, fmt.Sprint("did:plc:greedy", i)) != nil {
						break
					}
					took[i]++
					more = true
				}
			}
		}
		n := use(dm, "did:plc:other", 1<<30)
		t.Logf("%d greedy accounts have %d proofs each; another one still gets %d", tt.greedy, took[0], n)
		if n < tt.left {
			t.Errorf("%d greedy accounts leave another one only %d proofs, want %d", tt.greedy, n, tt.left)
		}
		// Few are taken for a greedy one because they share its counters.
		refused := 0
		for i := range 2000 {
			refused += 1 - use(dm, fmt.Sprint("did:plc:small", i), 1)
		}
		if refused > 20 {
			t.Errorf("beside %d greedy accounts, %d of 2,000 can't make a single request", tt.greedy, refused)
		}
		if tt.greedy == 1 && took[0] != constants.ResourceProofReplayPerAccount {
			t.Errorf("an account that is alone gets %d proofs, want %d", took[0], constants.ResourceProofReplayPerAccount)
		}
	}
}

// When there is no room, the log says so once a minute, and names nobody.
func TestReplayCacheFullIsLogged(t *testing.T) {
	var log bytes.Buffer
	dm := NewManager(ManagerArgs{
		ResourceProofLimits: ReplayLimits{Max: 5, MaxPerNamespace: 2},
		Logger:              slog.New(slog.NewTextHandler(&log, nil)),
	})
	for i := range 40 {
		_ = dm.ConsumeResourceProof(&Proof{JTI: fmt.Sprint("jti-", i)}, fmt.Sprint("did:plc:", i%4))
	}
	if n := strings.Count(log.String(), "\n"); n != 1 {
		t.Fatalf("%d lines, want 1:\n%s", n, &log)
	}
	dm.resourceJTIs.pools[0].logged = time.Now().Add(-time.Minute)
	_ = dm.ConsumeResourceProof(&Proof{JTI: "jti-more"}, "did:plc:1")
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[1], `part="DPoP proofs of requests" remembered=5 holders=4 refused=35`) {
		t.Fatalf("a minute later:\n%s", &log)
	}
	if strings.Contains(log.String(), "did:") || strings.Contains(log.String(), "jti-") {
		t.Fatalf("the log names somebody:\n%s", &log)
	}
}

// Each cache has a key of its own.
func TestReplayCacheKeys(t *testing.T) {
	a, _ := newTestReplayCache(1)
	b, _ := newTestReplayCache(1)
	if a.key == b.key || a.key == [32]byte{} {
		t.Fatal("two caches have the same key, or none")
	}
	if a.digest(0, "x") == b.digest(0, "x") {
		t.Fatal("two caches have the same digest for a jti")
	}
	if a.digest(0, "x") == a.digest(1, "x") {
		t.Fatal("a jti and a namespace have the same digest")
	}
}
