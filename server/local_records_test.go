package server

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/models"
	"gorm.io/gorm"
)

// recordsSinceSlowly reads every record of the repo to find what recordsSince
// looks up through the recent blocks.
func recordsSinceSlowly(t *testing.T, s *Server, did, rev string) string {
	t.Helper()
	var records []models.Record
	if err := s.db.Client().Where("did = ?", did).Order("created_at").Find(&records).Error; err != nil {
		t.Fatal(err)
	}
	var out []string
	older := false
	for _, r := range records {
		if r.CreatedAt <= rev {
			older = true
			continue
		}
		if len(out) < maxLocalRecords {
			out = append(out, fmt.Sprintf("at://%s/%s/%s %s", did, r.Nsid, r.Rkey, r.Cid))
		}
	}
	if !older {
		return ""
	}
	profile, posts := "", []string{}
	for _, r := range out {
		switch {
		case strings.Contains(r, "/app.bsky.actor.profile/self "):
			profile = r
		case strings.Contains(r, "/app.bsky.feed.post/"):
			posts = append(posts, r)
		}
	}
	return fmt.Sprint(profile, posts)
}

func describeLocal(l *localRecords) string {
	if l.profile == nil && l.posts == nil {
		return ""
	}
	profile, posts := "", []string{}
	if l.profile != nil {
		profile = l.profile.uri + " " + l.profile.cid
	}
	for _, p := range l.posts {
		posts = append(posts, p.uri+" "+p.cid)
	}
	return fmt.Sprint(profile, posts)
}

func TestRecordsSince(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			s := newTestServer(t)
			if backend == "postgres" {
				pg := postgresTestDB(t)
				if err := pg.AutoMigrate(&models.Actor{}, &models.Repo{}, &models.Block{}, &models.RecentBlocks{}, &models.RepeatedRecord{}, &models.Record{}, &models.PublicBlobRef{}, &models.PublicBlobIndex{}, &models.Blob{}, &models.BlobPart{}, &models.Takedown{}); err != nil {
					t.Fatal(err)
				}
				s.db = db.NewDB(pg)
			}
			s.evtman = s.newTestEvtman(t)
			s.repoman = NewRepoMan(s)
			account := s.createTestAccount(t, "since.pds.test")
			_, genesis := s.seedGenesisRepo(t, account.Did, account.SigningKey)
			revs := []string{genesis}

			random := rand.New(rand.NewPCG(1, 2))
			collections := []string{postCollection, postCollection, "app.bsky.feed.like", "app.bsky.graph.follow"}
			live := map[string]string{}
			compared := 0
			check := func(rev string) {
				t.Helper()
				local, err := s.recordsSince(context.Background(), account.Did, rev)
				if err != nil {
					t.Fatal(err)
				}
				want := recordsSinceSlowly(t, s, account.Did, rev)
				if want == "[]" {
					want = "" // only records of other collections
				}
				if got := describeLocal(local); got != want {
					t.Fatalf("since %s:\ngot  %s\nwant %s", rev, got, want)
				}
				if want != "" {
					compared++
				}
			}
			for range 120 {
				var ops []Op
				used := map[string]bool{}
				for range 1 + random.IntN(4) {
					op := Op{Type: OpTypeCreate, Collection: collections[random.IntN(len(collections))], Rkey: strPtr(fmt.Sprintf("r%d", random.IntN(60)))}
					if random.IntN(8) == 0 {
						op.Collection, op.Rkey = profileCollection, strPtr("self")
					}
					key := op.Collection + "/" + *op.Rkey
					if used[key] {
						continue
					}
					used[key] = true
					// Some records repeat, so that their blocks are there already.
					// (One that is written again as it was is not looked for: the
					// tree stays the same, and the AppView has it.)
					text := fmt.Sprint(random.IntN(100))
					if live[key] == text {
						continue
					}
					op.Record = &MarshalableMap{"$type": op.Collection, "text": text}
					if live[key] != "" {
						op.Type = OpTypeUpdate
						if random.IntN(3) == 0 {
							op.Type, op.Record, text = OpTypeDelete, nil, ""
						}
					}
					live[key] = text
					ops = append(ops, op)
				}
				if len(ops) == 0 {
					continue
				}
				mustApply(t, s, account.Did, ops...)
				revs = append(revs, mustRepoActor(t, s, account.Did).Rev)
				check(revs[len(revs)-1])
				check(revs[max(0, len(revs)-2)])
				check(revs[random.IntN(len(revs))])
			}
			if compared < 100 {
				t.Fatalf("only %d comparisons found anything", compared)
			}
			for _, rev := range []string{"", "nope", "zzzzzzzzzzzzz"} {
				if local, err := s.recordsSince(context.Background(), account.Did, rev); err != nil || describeLocal(local) != "" {
					t.Errorf("since %q: %v %v", rev, local, err)
				}
			}
		})
	}
}

// After an account moves here, or on a new one, every record is newer than
// what the AppView knows of, and none of them is merged.
func TestRecordsSinceNeedsAnOlderRecord(t *testing.T) {
	s := newTestServer(t)
	s.evtman = s.newTestEvtman(t)
	s.repoman = NewRepoMan(s)
	account := s.createTestAccount(t, "moved.pds.test")
	_, genesis := s.seedGenesisRepo(t, account.Did, account.SigningKey)
	mustApply(t, s, account.Did, Op{Type: OpTypeCreate, Collection: postCollection, Rkey: strPtr("one"), Record: rmPostRecord("one")})
	after := mustRepoActor(t, s, account.Did).Rev
	mustApply(t, s, account.Did, Op{Type: OpTypeCreate, Collection: postCollection, Rkey: strPtr("two"), Record: rmPostRecord("two")})
	for rev, want := range map[string]int{genesis: 0, after: 1} {
		local, err := s.recordsSince(context.Background(), account.Did, rev)
		if err != nil || len(local.posts) != want {
			t.Errorf("since %s: %+v %v, want %d", rev, local, err, want)
		}
	}
}

func TestLocalRecordsLag(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 500e6, time.UTC)
	l := &localRecords{profile: &localRecord{indexedAt: "2026-12-17T10:00:00.100Z"}, posts: []localRecord{{indexedAt: "2026-12-17T09:59:58.500Z"}, {indexedAt: "2026-12-17T10:00:00.400Z"}}}
	if got := l.lag(now); got != 2*time.Second {
		t.Errorf("lag %v", got)
	}
	l.posts = nil
	if got := l.lag(now); got != 400*time.Millisecond {
		t.Errorf("lag of the profile %v", got)
	}
}

// A like next to a post must not make SQLite read all of the account's records
// to find the two.
func TestRecordsSincePlan(t *testing.T) {
	f := newMergeFixture(t, createPost("new", ""), Op{Type: OpTypeCreate, Collection: "app.bsky.feed.like", Rkey: strPtr("a"), Record: &MarshalableMap{"$type": "app.bsky.feed.like"}})
	type statement struct {
		query string
		args  []any
	}
	var ran []statement
	if err := watched(f.s.db.Client()).Callback().Row().After("gorm:row").Register("test:capture", func(tx *gorm.DB) {
		ran = append(ran, statement{tx.Statement.SQL.String(), tx.Statement.Vars})
	}); err != nil {
		t.Fatal(err)
	}
	local, err := f.s.recordsSince(t.Context(), f.account.Did, f.rev)
	if err != nil || len(local.posts) != 1 {
		t.Fatalf("%+v, %v", local, err)
	}
	if len(ran) != 3 {
		t.Errorf("ran %d queries, want 3", len(ran))
	}
	for _, q := range slices.Clone(ran) {
		want := "(did=? AND nsid=? AND rkey=?)"
		switch {
		case strings.Contains(q.query, "FROM blocks"):
			want = "idx_blocks_by_rev (did=? AND rev>?)"
		case strings.Contains(q.query, "SELECT 1 "):
			want = "(did=?)" // stops at the first
		}
		if plan := sqliteQueryPlan(t, f.s, q.query, q.args...); !strings.Contains(plan, want) {
			t.Errorf("%s\n%s\nwant a search by %s", q.query, plan, want)
		}
	}
}
