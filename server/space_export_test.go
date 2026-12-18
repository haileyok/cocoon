package server

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/haileyok/cocoon/space"
	"gorm.io/gorm"
)

// readArchive reads an exported repo and checks that its records are the ones
// its commit covers.
func readArchive(t *testing.T, archive []byte) (*space.RepoStarReader, int) {
	t.Helper()
	rr, err := space.ReadRepoStar(bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	for n := 0; ; n++ {
		if _, err := rr.Next(); err == io.EOF {
			return rr, n
		} else if err != nil {
			t.Fatalf("after %d records: %v", n, err)
		}
	}
}

// A repo that is written to while it is exported comes out as of one commit. An
// account that never stops writing is made to wait in the end.
func TestSpaceGetRepoIsOneCommit(t *testing.T) {
	for _, c := range []struct {
		name   string
		writes int32 // how many reads of the records have a write just before them
	}{{"one write", 1}, {"writes without end", 1000}} {
		t.Run(c.name, func(t *testing.T) {
			p := newSpaceNet(t).newPDS()
			var alice *actor
			var sp string
			var left atomic.Int32
			hook := func(db *gorm.DB) {
				if _, ordered := db.Statement.Clauses["ORDER BY"]; !ordered || db.Statement.Table != "space_records" || left.Add(-1) < 0 {
					return
				}
				written := make(chan struct{})
				go func() {
					defer close(written)
					if r := doWrite(alice, sp, writeOpts{}); r.status != 200 {
						t.Errorf("write: %d %s", r.status, r.raw)
					}
				}()
				// The last try holds the account's lock, so there the write
				// waits for the export.
				lock, _ := p.s.repoWriteLocks.Load(alice.did)
				if mu := lock.(*sync.Mutex); mu.TryLock() {
					mu.Unlock()
					<-written
				} else {
					t.Cleanup(func() { <-written })
				}
			}
			callbacks := watched(p.s.db.Client()).Callback()
			if err := errors.Join(callbacks.Row().Before("gorm:row").Register("test:write", hook),
				callbacks.Query().Before("gorm:query").Register("test:write", hook)); err != nil {
				t.Fatal(err)
			}
			alice = p.createActor("alice")
			sp = createSpace(t, alice, spaceOpts{})
			mustOK(t, doWrite(alice, sp, writeOpts{}))

			left.Store(c.writes)
			r := mustOK(t, alice.get("com.atproto.space.getRepo", map[string]string{"space": sp, "repo": alice.did}))
			if _, n := readArchive(t, r.raw); n < 2 {
				t.Errorf("%d records, want the one written meanwhile too", n)
			}
		})
	}
}

// A large export is not held in memory, and leaves no file behind.
func TestSpaceGetRepoLarge(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	p := newSpaceNet(t).newPDS()
	alice := p.createActor("alice")
	sp := createSpace(t, alice, spaceOpts{})
	const records, size = 14, 900_000
	for i := range records {
		mustOK(t, alice.post("com.atproto.space.createRecord", map[string]any{"space": sp, "repo": alice.did, "collection": "com.example.note",
			"rkey": fmt.Sprint("r", i), "record": map[string]any{"text": strings.Repeat("x", size)}}))
	}
	params := map[string]string{"space": sp, "repo": alice.did}
	r := mustOK(t, alice.get("com.atproto.space.getRepo", params))
	if _, n := readArchive(t, r.raw); n != records || len(r.raw) < records*size {
		t.Fatalf("%d records in %d bytes", n, len(r.raw))
	}
	if got := r.header.Get("Content-Length"); got != fmt.Sprint(len(r.raw)) {
		t.Errorf("Content-Length %s of %d bytes", got, len(r.raw))
	}

	// The database driver copies each record once. Holding the export too takes
	// about four times its size.
	req, err := http.NewRequest(http.MethodGet, p.url+"/xrpc/com.atproto.space.getRepo?space="+sp+"&repo="+alice.did, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", alice.auth()["Authorization"])
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if n, err := io.Copy(io.Discard, resp.Body); err != nil || n != int64(len(r.raw)) {
		t.Fatalf("read %d bytes: %v", n, err)
	}
	runtime.ReadMemStats(&after)
	if got := after.TotalAlloc - before.TotalAlloc; got > 3*uint64(len(r.raw)) {
		t.Errorf("allocated %d MB to export %d MB", got>>20, len(r.raw)>>20)
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) > 0 {
		t.Errorf("left in the temporary directory: %v %v", left, err)
	}
}
