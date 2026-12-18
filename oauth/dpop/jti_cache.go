package dpop

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"log/slog"
	"math"
	"math/bits"
	"slices"
	"sync"
	"time"
)

// ErrReplayCacheFull is returned when recording an identifier would exceed a
// replay cache's capacity: its pool's cap, or its namespace's share of the
// pool. The credential is refused rather than a live entry forgotten.
var ErrReplayCacheFull = errors.New("replay cache is full")

// ErrCredentialEnded is returned for a credential that was accepted when it was
// checked, and no longer is.
var ErrCredentialEnded = errors.New("credential is no longer accepted")

// What an entry takes at most, and what the counts of a pool's namespaces take in each
// generation. TestReplayCacheMemory measures it.
const (
	replayEntryBytes = 14
	holderBytes      = 4 * holderRows * holderSlots
)

// ReplayLimits caps one pool of a ReplayCache: by Bytes and FreeShare, or by Max.
type ReplayLimits struct {
	// Bytes is the most memory the pool may take. One namespace, a client or an
	// account, may then hold 1/FreeShare as many entries as there is still room for.
	// So its share gets smaller as the pool fills, and n namespaces that take all
	// they can leave FreeShare/(n+FreeShare) of the pool to the others.
	Bytes, FreeShare int
	// Max is the most entries the pool may hold.
	Max int
	// MaxPerNamespace is the most entries one namespace may hold in the
	// pool, so that one client or account can only exhaust its own share. 0 means
	// no such limit, next to FreeShare.
	MaxPerNamespace int
}

// ReplayPool is one pool of a ReplayCache.
type ReplayPool struct {
	Name string // for the log
	ReplayLimits
}

type replayPool struct {
	ReplayPool
	entries int
	sets    int // generations with entries of this pool
	refused int // since the last line in the log
	logged  time.Time
}

// admits reports whether a namespace with held entries may have another one. first
// says that it would be the pool's first in its generation.
func (p *replayPool) admits(held int, first bool) bool {
	if p.Bytes == 0 {
		return p.entries < p.Max && held < p.MaxPerNamespace
	}
	sets := p.sets
	if first {
		sets++
	}
	room := (p.Bytes-sets*holderBytes)/replayEntryBytes - p.entries
	return room > 0 && held < room/p.FreeShare && (p.MaxPerNamespace == 0 || held < p.MaxPerNamespace)
}

// ReplayCache remembers single-use identifiers (DPoP proof and client
// assertion jtis) for as long as the credential carrying them could still be
// accepted.
//
// A live entry is never evicted: an LRU would let anyone who can mint valid
// credentials flush a victim's jti and replay a captured credential. When a
// pool or namespace is at its cap, new identifiers are refused instead (fail
// closed).
//
// Identifiers are unique across the whole cache, but capacity is accounted
// per pool (for example, PAR and token requests), so filling one pool cannot
// refuse requests of another, and per namespace within a pool (a client or
// an account), so one namespace can only exhaust its own share.
//
// Entries are grouped by the generation in which their credential stops being
// accepted. What generations are is up to the caller: a function says which is
// the oldest that is still accepted, and it is asked under the cache's lock.
// Older generations are dropped whole then, and their credentials refused. So a
// credential is never forgotten before it is refused, however long the request
// took from its check to here.
//
// An entry is 8 bytes of a digest with a random key. Equal identifiers have
// equal digests, so a replay is always noticed. Two different ones have the same
// with a chance of 1 in 2^64: then a good credential is refused. Of a namespace
// nothing is kept but its count, however long its name.
type ReplayCache struct {
	key    [32]byte // never to be logged: with it, digests that collide can be made
	oldest func() int64
	logger *slog.Logger

	mu    sync.Mutex
	pools []replayPool
	sets  []*replaySet
}

// replaySet is what is remembered of one generation.
type replaySet struct {
	gen  int64
	jtis [64]digestSet // by the digest's first 6 bits, so that only a small part grows at a time
	// By pool.
	entries []int
	held    []*holderCounts // nil without entries
}

const (
	holderRows  = 4
	holderSlots = 1 << 14
)

// holderCounts counts the entries of namespaces in a fixed amount of memory. Each
// namespace has a counter in every row, and shares it with others. The lowest of its
// counters is never too low, and too high only if each is shared with one that has
// many: when 1,000 take all they can, that is so for about one in 70,000 of the others.
// Nobody can choose with whom, since the key is secret.
type holderCounts [holderRows][holderSlots]uint32

// at returns holder's counter in a row.
func (c *holderCounts) at(row int, holder uint64) *uint32 {
	return &c[row][holder>>(16*row)%holderSlots]
}

// holders returns about how many namespaces are counted, from how many counters are
// still 0.
func (c *holderCounts) holders() int {
	zero := 0
	for _, n := range c[0] {
		if n == 0 {
			zero++
		}
	}
	return int(math.Round(-holderSlots * math.Log(float64(max(zero, 1))/holderSlots)))
}

// NewReplayCache returns a cache with these pools. oldest returns the oldest
// generation whose credentials are accepted now.
func NewReplayCache(oldest func() int64, logger *slog.Logger, pools ...ReplayPool) *ReplayCache {
	if len(pools) == 0 {
		panic("dpop: a replay cache needs at least one pool")
	}
	r := &ReplayCache{oldest: oldest, logger: logger, pools: make([]replayPool, len(pools))}
	for i, p := range pools {
		r.pools[i].ReplayPool = p
	}
	_, _ = rand.Read(r.key[:]) // never fails
	return r
}

// digest never returns 0. Different kinds of s have different digests.
func (r *ReplayCache) digest(kind byte, s string) uint64 {
	b := make([]byte, 0, 128)
	b = append(b, r.key[:]...)
	b = append(b, kind)
	b = append(b, s...)
	sum := sha256.Sum256(b)
	return max(binary.LittleEndian.Uint64(sum[:]), 1)
}

// Unique records key until generation gen has ended and reports whether it was
// unused anywhere in the cache. The entry counts against pool and, within it,
// namespace. It records nothing and returns ErrReplayCacheFull when either is at
// capacity, and ErrCredentialEnded when gen has ended already.
func (r *ReplayCache) Unique(pool int, namespace, key string, gen int64) (bool, error) {
	jti, holder := r.digest(0, key), r.digest(byte(1+pool), namespace)

	r.mu.Lock()
	unique, err := r.record(pool, holder, jti, gen)
	var line []any
	if err == ErrReplayCacheFull {
		line = r.refusal(pool)
	}
	r.mu.Unlock()

	if line != nil {
		r.logger.Warn("no room to remember a DPoP proof or client assertion", line...)
	}
	return unique, err
}

func (r *ReplayCache) record(pool int, holder, jti uint64, gen int64) (bool, error) {
	oldest := r.oldest()
	r.sets = slices.DeleteFunc(r.sets, func(s *replaySet) bool {
		if s.gen >= oldest {
			return false
		}
		for i := range r.pools {
			r.pools[i].entries -= s.entries[i]
			if s.held[i] != nil {
				r.pools[i].sets--
			}
		}
		return true
	})
	if gen < oldest {
		return false, ErrCredentialEnded
	}

	var set *replaySet
	var held [holderRows]int
	for _, s := range r.sets {
		if s.jtis[jti>>58].has(jti) {
			return false, nil
		}
		if s.held[pool] != nil {
			for row := range held {
				held[row] += int(*s.held[pool].at(row, holder))
			}
		}
		if s.gen == gen {
			set = s
		}
	}
	first := set == nil || set.held[pool] == nil
	p := &r.pools[pool]
	if !p.admits(slices.Min(held[:]), first) {
		return false, ErrReplayCacheFull
	}
	if set == nil {
		set = &replaySet{gen: gen, entries: make([]int, len(r.pools)), held: make([]*holderCounts, len(r.pools))}
		r.sets = append(r.sets, set)
	}
	if first {
		set.held[pool] = new(holderCounts)
		p.sets++
	}
	set.jtis[jti>>58].add(jti)
	for row := range held {
		*set.held[pool].at(row, holder)++
	}
	set.entries[pool]++
	p.entries++
	return true, nil
}

// refusal counts one for want of room. Once a minute it returns what to log: how many
// were refused since the last line, and about how many accounts or clients hold how much.
func (r *ReplayCache) refusal(pool int) []any {
	p := &r.pools[pool]
	p.refused++
	if !p.logged.IsZero() && time.Since(p.logged) < time.Minute {
		return nil
	}
	holders := 0 // in the generation with the most, so there may be more
	for _, s := range r.sets {
		if s.held[pool] != nil {
			holders = max(holders, s.held[pool].holders())
		}
	}
	line := []any{"part", p.Name, "remembered", p.entries, "holders", holders, "refused", p.refused}
	p.logged, p.refused = time.Now(), 0
	return line
}

// Len returns the number of entries held in pool.
func (r *ReplayCache) Len(pool int) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pools[pool].entries
}

// digestSet is a set of digests that share their first 6 bits: an open table, 0
// where it is empty. In a map each would take three times the room.
type digestSet struct {
	slots []uint64
	n     int
}

// slot is where the search for d begins.
func (s *digestSet) slot(d uint64) int {
	i, _ := bits.Mul64(d<<6, uint64(len(s.slots)))
	return int(i)
}

func (s *digestSet) has(d uint64) bool {
	if s.n == 0 {
		return false
	}
	for i := s.slot(d); s.slots[i] != 0; i = s.next(i) {
		if s.slots[i] == d {
			return true
		}
	}
	return false
}

func (s *digestSet) next(i int) int {
	if i++; i == len(s.slots) {
		return 0
	}
	return i
}

// add adds d, which isn't in the set.
func (s *digestSet) add(d uint64) {
	if s.n >= len(s.slots)*4/5 {
		old := s.slots
		s.slots = make([]uint64, max(8, len(old)*5/4))
		for _, o := range old {
			if o != 0 {
				s.put(o)
			}
		}
	}
	s.put(d)
	s.n++
}

func (s *digestSet) put(d uint64) {
	i := s.slot(d)
	for s.slots[i] != 0 {
		i = s.next(i)
	}
	s.slots[i] = d
}
