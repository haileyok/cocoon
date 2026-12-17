package main

import (
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"time"

	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/crypto"
)

// params are the assumptions about the population. They are written into the
// state directory with the data.
type params struct {
	Accounts int       `json:"accounts"`
	Seed     uint64    `json:"seed"`
	Now      time.Time `json:"now"`
	// MedianRecords and Sigma are those of the lognormal distribution of writes
	// per account, which is cut off at MaxRecords.
	MedianRecords float64 `json:"medianRecords"`
	Sigma         float64 `json:"sigma"`
	MaxRecords    int     `json:"maxRecords"`
	BigFrom       int     `json:"bigFrom"` // records from which an account's kind is "big"
	HistoryDays   int     `json:"historyDays"`
	EventHours    int     `json:"eventHours"` // how far back the event logs go
	// ImportShare is the part of the accounts that moved here with their
	// records, so that those were written all at once.
	ImportShare float64 `json:"importShare"`
	// DeletePercent of the likes, follows, reposts and blocks are undone later,
	// and half as many of the posts.
	DeletePercent int `json:"deletePercent"`
	// AvatarShare of the accounts have an avatar, ImagesPerMille of the posts
	// an image. BlobKB is the mean size of both.
	AvatarShare    float64 `json:"avatarShare"`
	ImagesPerMille int     `json:"imagesPerMille"`
	BlobKB         int     `json:"blobKB"`
	PrefsShare     float64 `json:"prefsShare"` // accounts that have saved preferences
}

// model says everything about the accounts and the posts as functions of their
// numbers, so that both servers' writers and every account's likes agree on them
// without keeping them in memory.
type model struct {
	params
	now    int64 // all times are microseconds
	start  int64
	accts  []account
	byFame []int32 // the most liked and followed first
}

type account struct {
	idx         int
	did, handle string
	n           int   // writes, apart from deletes
	t0          int64 // created
	slot        int64 // one write falls into each slot of this length
	imported    int   // how many of them came with an import
	importedAt  int64
	profile     bool
	avatar      bool
	prefs       bool
	weight      float64
}

const (
	usHour = int64(time.Hour / time.Microsecond)
	usDay  = 24 * usHour
)

// mix is a hash of its arguments (splitmix64).
func mix(xs ...uint64) uint64 {
	h := uint64(0x9e3779b97f4a7c15)
	for _, x := range xs {
		h += x + 0x9e3779b97f4a7c15
		h = (h ^ (h >> 30)) * 0xbf58476d1ce4e5b9
		h = (h ^ (h >> 27)) * 0x94d049bb133111eb
		h ^= h >> 31
	}
	return h
}

func unit(h uint64) float64 { return float64(h>>11) / (1 << 53) }

// The salts keep the choices independent.
const (
	saltTime = iota + 1
	saltKind
	saltPost
	saltText
	saltTarget
	saltDelete
	saltDeleteAt
	saltRkey
	saltBlob
	saltSample
)

func newModel(p params) *model {
	m := &model{params: p, now: p.Now.UnixMicro()}
	m.start = m.now - int64(p.HistoryDays)*usDay
	m.accts = make([]account, p.Accounts)
	r := rand.New(rand.NewPCG(p.Seed, 1))
	fame := make([]float64, p.Accounts)
	// Sizes are the distribution's quantiles in random order, so that a small
	// set has the same shape as a large one.
	for i, q := range r.Perm(p.Accounts) {
		a := &m.accts[i]
		a.idx = i
		a.did = didFor(p.Seed, i)
		a.handle = fmt.Sprintf("u%06d.perf.test", i)
		z := math.Sqrt2 * math.Erfinv(2*(float64(q)+0.5)/float64(p.Accounts)-1)
		a.n = min(max(int(p.MedianRecords*math.Exp(p.Sigma*z)), 1), p.MaxRecords)
		m.period(a, r)
		a.profile = a.n > 1 && r.Float64() < 0.8
		a.avatar = a.profile && r.Float64() < p.AvatarShare/0.8
		a.prefs = r.Float64() < p.PrefsShare
		a.weight = math.Sqrt(1+float64(a.n)) * math.Exp(r.NormFloat64())
		fame[i] = math.Log(1+float64(a.n)) + 2*r.NormFloat64()
	}
	m.byFame = make([]int32, p.Accounts)
	for i := range m.byFame {
		m.byFame[i] = int32(i)
	}
	slices.SortFunc(m.byFame, func(a, b int32) int {
		if fame[a] > fame[b] {
			return -1
		}
		return 1
	})
	return m
}

// period chooses when the account was made, whether it's still active, and
// whether it was imported.
func (m *model) period(a *account, r *rand.Rand) {
	least := int64(a.n) * 5 * 60 * 1e6 // at most 288 writes a day
	whole := m.now - m.start
	age := max(least+usHour, int64(r.Float64()*float64(whole)))
	a.t0 = m.now - min(age, whole)
	left := m.now - a.t0
	stays := 0.8
	if a.n < 10 {
		stays = 0.25
	} else if a.n < 100 {
		stays = 0.5
	}
	span := left
	if r.Float64() > stays {
		u := r.Float64()
		if a.n < 10 { // most look around for a day or two
			span = int64(u * float64(2*usDay))
		} else {
			span = int64(u * u * float64(left))
		}
		span = min(max(span, least, int64(a.n)*30*1e6), left)
	}
	a.slot = max(span/int64(a.n), 1000)
	if a.n >= 5 && r.Float64() < m.ImportShare {
		// It moved here at some time in its period, with what it had by then. Its
		// account here is made just before the import.
		a.imported = max(1, int(float64(a.n)*(0.2+0.8*r.Float64())))
		a.importedAt = a.t0 + int64(a.imported)*a.slot + 1
		if a.importedAt > m.eventsFrom()-usDay { // no imports in the event log
			a.imported, a.importedAt = 0, 0
		}
	}
}

func (m *model) eventsFrom() int64 { return m.now - int64(m.EventHours)*usHour }

// createdAt is when the account was made on this server.
func (a *account) createdAt() int64 {
	if a.imported > 0 {
		return a.importedAt - 60*1e6
	}
	return a.t0 - 5*1e6
}

func didFor(seed uint64, i int) string {
	h := sha256.Sum256(fmt.Appendf(nil, "did %d %d", seed, i))
	return "did:plc:" + strings.ToLower(base32.StdEncoding.EncodeToString(h[:15]))
}

func (m *model) signingKey(a *account) *crypto.K256PrivateKey {
	h := sha256.Sum256(fmt.Appendf(nil, "signing %d %d", m.Seed, a.idx))
	k, err := crypto.ParsePrivateK256(h[:])
	if err != nil {
		panic(err)
	}
	return k
}

func (m *model) kemKey(a *account) *crypto.P256PrivateKey {
	h := sha256.Sum256(fmt.Appendf(nil, "kem %d %d", m.Seed, a.idx))
	h[0] &= 0x7f // below the group's order
	k, err := crypto.ParsePrivateP256(h[:])
	if err != nil {
		panic(err)
	}
	return k
}

// kinds of writes
type kind uint8

const (
	kindProfile kind = iota
	kindPost
	kindLike
	kindFollow
	kindRepost
	kindBlock
)

var collections = [...]string{"app.bsky.actor.profile", "app.bsky.feed.post", "app.bsky.feed.like", "app.bsky.graph.follow", "app.bsky.feed.repost", "app.bsky.graph.block"}

// shares in percent of posts, likes, follows, reposts; the rest are blocks.
// New accounts mostly follow, old ones mostly like.
func shares(n int) [4]uint64 {
	switch {
	case n < 30:
		return [4]uint64{12, 25, 56, 5}
	case n < 10_000:
		return [4]uint64{16, 56, 14, 12}
	default:
		return [4]uint64{18, 62, 4, 14}
	}
}

const profileEvery = 400 // writes, after which a profile is changed

func (m *model) kind(a *account, j int) kind {
	if a.profile && j%profileEvery == 0 {
		return kindProfile
	}
	x := mix(m.Seed, uint64(a.idx), uint64(j), saltKind) % 100
	for i, s := range shares(a.n) {
		if x < s {
			return kindPost + kind(i)
		}
		x -= s
	}
	return kindBlock
}

// at is when the account wrote its j'th record.
func (m *model) at(a *account, j int) int64 {
	return a.t0 + int64(j)*a.slot + int64(mix(m.Seed, uint64(a.idx), uint64(j), saltTime)%uint64(a.slot))
}

func (m *model) rkey(a *account, j int) string {
	return atmos.NewTID(m.at(a, j), uint(mix(m.Seed, uint64(a.idx), uint64(j), saltRkey)%1024)).String()
}

func (m *model) isReply(a *account, j int) bool {
	return mix(m.Seed, uint64(a.idx), uint64(j), saltPost)%100 < 35
}

func (m *model) hasImage(a *account, j int) bool {
	return int(mix(m.Seed, uint64(a.idx), uint64(j), saltBlob)%1000) < m.ImagesPerMille
}

// deletedAt is when the j'th record was deleted, or 0.
func (m *model) deletedAt(a *account, j int, k kind) int64 {
	percent := m.DeletePercent * 2
	switch {
	case k == kindProfile:
		return 0
	case k == kindPost:
		percent = m.DeletePercent
		if m.hasImage(a, j) {
			return 0
		}
	}
	if int(mix(m.Seed, uint64(a.idx), uint64(j), saltDelete)%200) >= percent {
		return 0
	}
	after := -math.Log(1-unit(mix(m.Seed, uint64(a.idx), uint64(j), saltDeleteAt))) * float64(20*usDay)
	t := m.at(a, j) + 60*1e6 + int64(after)
	if t >= m.now {
		return 0
	}
	return t
}

// famous picks an account, the r'th most famous with a probability of about 1/r.
func (m *model) famous(u float64) *account {
	i := int(math.Exp(u*math.Log(float64(len(m.byFame))+1))) - 1
	return &m.accts[m.byFame[min(i, len(m.byFame)-1)]]
}

// findPost returns one of b's posts from before t, mostly a late one.
func (m *model) findPost(b *account, t int64, u float64, root bool) (int, bool) {
	if t <= b.t0 {
		return 0, false
	}
	j := int(min((t-b.t0)/b.slot, int64(b.n-1)))
	j -= int(-math.Log(1-u) * 20)
	for range 40 {
		if j < 0 {
			return 0, false
		}
		if m.kind(b, j) == kindPost && (!root || !m.isReply(b, j)) && m.at(b, j) < t {
			return j, true
		}
		j--
	}
	return 0, false
}
