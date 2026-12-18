package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ipfs/go-cid"

	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/internal/yield"
	"github.com/haileyok/cocoon/models"
)

// Others don't wait long for a processor while two do long work on the only one, over and
// over. Go takes it from them only every 10 ms, so without yield.Work it's 15 to 20.
func TestLongWorkLetsOthersGoOn(t *testing.T) {
	s, acct := endpointTestServer(t)
	s.repoman = NewRepoMan(s)
	manager, persister := s.newTestEvtmanPersister(t)
	s.evtman = manager
	const small, large = "app.bsky.feed.post", "app.bsky.feed.generator"
	var paths []string
	var records []MarshalableMap
	for i := range 5000 {
		coll, size := small, 200
		if i < 100 {
			coll, size = large, 20<<10
		}
		paths = append(paths, fmt.Sprintf("%s/%06d", coll, i))
		records = append(records, MarshalableMap{"$type": coll, "text": strings.Repeat("a", size) + fmt.Sprint(i)})
	}
	root, blocks, _ := importFixture(t, acct.Did, paths, records...)
	car := importCAR(t, []cid.Cid{root}, blocks)
	if code, msg := callImportRepo(t, s, acct, bytes.NewReader(car)); code != 200 {
		t.Fatal(code, msg)
	}
	for i := range 1000 {
		mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: small, Rkey: strPtr(fmt.Sprintf("e%06d", i)), Record: rmPostRecord(fmt.Sprint(i))})
	}
	const limit = 8 * time.Millisecond
	for _, work := range []struct {
		name string
		do   func(context.Context) error
	}{
		{"an export", func(ctx context.Context) error { return s.writeRepoCAR(ctx, io.Discard, acct.Did, "") }},
		{"a replay", func(ctx context.Context) error {
			return persister.Playback(ctx, 0, func(*firehose.Event) error { return nil })
		}},
		{"a page of large records", func(context.Context) error {
			w := serve(s, http.MethodGet, "/xrpc/com.atproto.repo.listRecords?limit=100&repo="+acct.Did+"&collection="+large, "", nil)
			if w.Code != 200 {
				return fmt.Errorf("%d %s", w.Code, w.Body)
			}
			return nil
		}},
		{"the check of an import", func(ctx context.Context) error {
			_, err := repocore.ReadImport(ctx, car, acct.Did)
			return err
		}},
		{"reading a whole tree", func(ctx context.Context) error {
			var repo models.Repo
			if err := s.db.Raw(ctx, "SELECT * FROM repos WHERE did = ?", nil, acct.Did).Scan(&repo).Error; err != nil {
				return err
			}
			root, err := repoRootCID(repo.Root)
			if err != nil {
				return err
			}
			_, err = s.repoman.openWhole(ctx, repo, root)
			return err
		}},
	} {
		t.Run(work.name, func(t *testing.T) {
			defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
			ctx, cancel := context.WithCancel(t.Context())
			var all sync.WaitGroup
			for range 2 {
				all.Go(func() {
					for ctx.Err() == nil {
						if err := work.do(ctx); err != nil && ctx.Err() == nil {
							t.Error(err)
							return
						}
					}
				})
			}
			// Other programs may keep the processor for a while, but not each time.
			var p90 time.Duration
			for range 3 {
				var waits []time.Duration
				for range 100 {
					start := time.Now()
					time.Sleep(time.Millisecond)
					waits = append(waits, time.Since(start)-time.Millisecond)
				}
				slices.Sort(waits)
				t.Logf("p50 %s, p90 %s, p99 %s", waits[50], waits[90], waits[98])
				if p90 = waits[90]; p90 <= limit {
					break
				}
			}
			cancel()
			all.Wait()
			if p90 > limit {
				t.Errorf("others waited for %s, a tenth of them longer", p90)
			}
			if n := yield.Working(); n != 0 {
				t.Errorf("%d still work", n)
			}
		})
	}
}
