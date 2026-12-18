// Command seed fills a local perf cocoon with synthetic accounts, records,
// blobs and spaces, and writes the account file the load generator reads.
package main

import (
	"context"
	"crypto/rand"
	"flag"
	"fmt"
	"log"
	mrand "math/rand/v2"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/haileyok/cocoon/perf/internal/pclient"
	"github.com/haileyok/cocoon/perf/internal/records"
)

const password = "perf-password-1"

var tids pclient.TIDs

func main() {
	pds := flag.String("pds", "http://127.0.0.1:2583", "PDS base URL")
	out := flag.String("out", defaultSeedPath(), "seed file to write")
	nAccounts := flag.Int("accounts", 200, "normal accounts")
	minRecs := flag.Int("min-records", 200, "min records per normal account")
	maxRecs := flag.Int("max-records", 1500, "max records per normal account")
	big := flag.String("big", "50000,200000", "record counts of the very large repos (comma separated, empty for none)")
	blobsPer := flag.Int("blobs", 2, "blobs uploaded per normal account (referenced from posts)")
	blobKB := flag.Int("blob-kb", 120, "average blob size in KiB")
	nSpaces := flag.Int("spaces", 20, "spaces (each governed by one normal account)")
	members := flag.Int("members", 5, "members per space besides the authority")
	spaceRecs := flag.Int("space-records", 200, "space records written by each member")
	batch := flag.Int("batch", 200, "applyWrites batch size")
	conc := flag.Int("concurrency", 16, "accounts seeded in parallel")
	flag.Parse()

	ctx := context.Background()
	c := pclient.New(*pds, *conc*2)
	seed := &pclient.Seed{Blobs: map[string][]string{}}
	start := time.Now()

	// Accounts.
	var bigCounts []int
	for _, f := range strings.Split(*big, ",") {
		if f = strings.TrimSpace(f); f != "" {
			n, err := strconv.Atoi(f)
			if err != nil {
				log.Fatalf("-big: %v", err)
			}
			bigCounts = append(bigCounts, n)
		}
	}
	r := mrand.New(mrand.NewPCG(1, 2))
	for i := range *nAccounts {
		n := *minRecs + int(float64(*maxRecs-*minRecs)*r.Float64()*r.Float64())
		seed.Accounts = append(seed.Accounts, &pclient.Account{Handle: fmt.Sprintf("u%05d.perf.test", i), Kind: "normal", Records: n})
	}
	for _, n := range bigCounts {
		seed.Accounts = append(seed.Accounts, &pclient.Account{Handle: fmt.Sprintf("big%dk.perf.test", n/1000), Kind: "big", Records: n})
	}
	parallel(len(seed.Accounts), *conc, func(i int) error {
		return createAccount(ctx, c, seed.Accounts[i])
	})
	log.Printf("created %d accounts in %s", len(seed.Accounts), time.Since(start).Round(time.Millisecond))
	if err := seed.Save(*out); err != nil {
		log.Fatal(err)
	}

	// Records (and blobs) per account. The big repos run alongside the
	// normal ones; each repo is written sequentially.
	var written atomic.Int64
	var mu sync.Mutex
	t0 := time.Now()
	done := make(chan struct{})
	go func() {
		tk := time.NewTicker(10 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-done:
				return
			case <-tk.C:
				log.Printf("... %d records written (%.0f/s)", written.Load(), float64(written.Load())/time.Since(t0).Seconds())
			}
		}
	}()
	parallel(len(seed.Accounts), *conc, func(i int) error {
		a := seed.Accounts[i]
		ar := mrand.New(mrand.NewPCG(uint64(i), 99))
		var blobs []records.Blob
		if a.Kind == "normal" {
			for range *blobsPer {
				b, err := uploadBlob(ctx, c, a, ar, *blobKB)
				if err != nil {
					return err
				}
				blobs = append(blobs, b)
			}
			mu.Lock()
			for _, b := range blobs {
				seed.Blobs[a.DID] = append(seed.Blobs[a.DID], b.CID)
			}
			mu.Unlock()
		}
		var avatar *records.Blob
		if len(blobs) > 0 {
			avatar = &blobs[0]
		}
		writes := []map[string]any{{
			"$type": "com.atproto.repo.applyWrites#create", "collection": "app.bsky.actor.profile", "rkey": "self",
			"value": records.Profile(ar, a.Handle, avatar),
		}}
		if len(blobs) > 0 {
			// One post embeds every blob, so each is referenced (and served
			// by sync.getBlob).
			writes = append(writes, map[string]any{"$type": "com.atproto.repo.applyWrites#create", "collection": "app.bsky.feed.post", "rkey": tids.Next(), "value": records.Post(ar, blobs)})
		}
		for range a.Records - len(writes) {
			col, rec := records.Random(ar, blobs)
			writes = append(writes, map[string]any{"$type": "com.atproto.repo.applyWrites#create", "collection": col, "rkey": tids.Next(), "value": rec})
		}
		for len(writes) > 0 {
			n := min(*batch, len(writes))
			if err := applyWrites(ctx, c, a, writes[:n]); err != nil {
				return err
			}
			written.Add(int64(n))
			writes = writes[n:]
		}
		return nil
	})
	close(done)
	log.Printf("wrote %d records in %s", written.Load(), time.Since(t0).Round(time.Millisecond))

	// Spaces.
	normal := seed.Accounts[:*nAccounts]
	if *nSpaces > len(normal) {
		*nSpaces = len(normal)
	}
	t1 := time.Now()
	const spaceType, collection = "com.example.group", "com.example.spaceRecord"
	for i := range *nSpaces {
		auth := normal[i]
		skey := fmt.Sprintf("perf-%d", i)
		var cs struct {
			Space string `json:"space"`
		}
		if _, err := c.Do(ctx, pclient.Req{NSID: "com.atproto.space.createSpace", Token: auth.Token, Body: map[string]any{
			"spaceType": spaceType, "skey": skey, "policy": map[string]any{"$type": "com.atproto.memberspace.policy"},
		}}, &cs); err != nil {
			log.Fatalf("createSpace: %v", err)
		}
		sp := &pclient.Space{URI: cs.Space, Authority: auth.DID, Collection: collection, Records: *spaceRecs, Members: []string{auth.DID}}
		var ms []map[string]any
		for j := 1; j <= *members; j++ {
			m := normal[(i+j*7)%len(normal)]
			if m.DID == auth.DID {
				continue
			}
			sp.Members = append(sp.Members, m.DID)
			ms = append(ms, map[string]any{"did": m.DID, "read": true, "write": true})
		}
		if _, err := c.Do(ctx, pclient.Req{NSID: "com.atproto.memberspace.putMembers", Token: auth.Token, Body: map[string]any{"space": sp.URI, "members": ms}}, nil); err != nil {
			log.Fatalf("putMembers: %v", err)
		}
		seed.Spaces = append(seed.Spaces, sp)
	}
	byDID := map[string]*pclient.Account{}
	for _, a := range seed.Accounts {
		byDID[a.DID] = a
	}
	type job struct {
		sp *pclient.Space
		m  *pclient.Account
	}
	var jobs []job
	for _, sp := range seed.Spaces {
		for _, d := range sp.Members {
			jobs = append(jobs, job{sp, byDID[d]})
		}
	}
	parallel(len(jobs), *conc, func(i int) error {
		j := jobs[i]
		jr := mrand.New(mrand.NewPCG(uint64(i), 7))
		left := j.sp.Records
		for left > 0 {
			n := min(100, left)
			ws := make([]map[string]any, n)
			for k := range ws {
				ws[k] = map[string]any{"$type": "com.atproto.space.applyWrites#create", "collection": j.sp.Collection, "rkey": tids.Next(), "value": records.SpaceRecord(jr, j.sp.Collection)}
			}
			if _, err := c.Do(ctx, pclient.Req{NSID: "com.atproto.space.applyWrites", Token: j.m.Token, Body: map[string]any{"space": j.sp.URI, "repo": j.m.DID, "writes": ws}}, nil); err != nil {
				return fmt.Errorf("space applyWrites %s: %w", j.m.Handle, err)
			}
			left -= n
		}
		return nil
	})
	log.Printf("created %d spaces with %d member repos in %s", len(seed.Spaces), len(jobs), time.Since(t1).Round(time.Millisecond))

	if err := seed.Save(*out); err != nil {
		log.Fatal(err)
	}
	log.Printf("seed written to %s; total %s", *out, time.Since(start).Round(time.Millisecond))
}

func parallel(n, conc int, fn func(i int) error) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, conc)
	var firstErr error
	var once sync.Once
	for i := range n {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			if err := fn(i); err != nil {
				once.Do(func() { firstErr = err })
			}
		})
	}
	wg.Wait()
	if firstErr != nil {
		log.Fatal(firstErr)
	}
}

func createAccount(ctx context.Context, c *pclient.Client, a *pclient.Account) error {
	var out struct {
		AccessJwt  string `json:"accessJwt"`
		RefreshJwt string `json:"refreshJwt"`
		Did        string `json:"did"`
	}
	// An address may create 100 accounts in 5 minutes. From this machine both
	// servers believe the header, so each account gets an address of its own.
	ip := fmt.Sprintf("198.18.%d.%d", mrand.IntN(256), mrand.IntN(256))
	_, err := c.Do(ctx, pclient.Req{NSID: "com.atproto.server.createAccount", Headers: map[string]string{"X-Forwarded-For": ip}, Body: map[string]string{
		"handle": a.Handle, "email": strings.ReplaceAll(a.Handle, ".", "-") + "@perf.test", "password": password,
	}}, &out)
	if err != nil {
		return fmt.Errorf("createAccount %s: %w", a.Handle, err)
	}
	a.DID, a.Token, a.Refresh, a.Password = out.Did, out.AccessJwt, out.RefreshJwt, password
	return nil
}

func uploadBlob(ctx context.Context, c *pclient.Client, a *pclient.Account, r *mrand.Rand, avgKB int) (records.Blob, error) {
	size := avgKB*512 + r.IntN(avgKB*1024)
	buf := make([]byte, size)
	_, _ = rand.Read(buf)
	// A JPEG signature so content sniffing agrees with the declared type.
	copy(buf, []byte{0xff, 0xd8, 0xff, 0xe0})
	var out struct {
		Blob struct {
			Ref struct {
				Link string `json:"$link"`
			} `json:"ref"`
			MimeType string `json:"mimeType"`
			Size     int64  `json:"size"`
		} `json:"blob"`
	}
	if _, err := c.Do(ctx, pclient.Req{NSID: "com.atproto.repo.uploadBlob", Token: a.Token, RawBody: buf, ContentType: "image/jpeg"}, &out); err != nil {
		return records.Blob{}, fmt.Errorf("uploadBlob %s: %w", a.Handle, err)
	}
	return records.Blob{CID: out.Blob.Ref.Link, MimeType: out.Blob.MimeType, Size: out.Blob.Size}, nil
}

func applyWrites(ctx context.Context, c *pclient.Client, a *pclient.Account, writes []map[string]any) error {
	for attempt := 0; ; attempt++ {
		_, err := c.Do(ctx, pclient.Req{NSID: "com.atproto.repo.applyWrites", Token: a.Token, Body: map[string]any{"repo": a.DID, "writes": writes}}, nil)
		if err == nil {
			return nil
		}
		// Access tokens expire; refresh once and retry.
		if pe, ok := err.(*pclient.Error); ok && (pe.Status == 400 || pe.Status == 401) && strings.Contains(pe.Body, "xpired") && attempt == 0 {
			if lerr := c.Login(ctx, a); lerr != nil {
				return lerr
			}
			continue
		}
		return fmt.Errorf("applyWrites %s: %w", a.Handle, err)
	}
}

// defaultSeedPath is $PERF_DIR/state/seed.json (PERF_DIR defaults to
// /tmp/cocoon-perf, as in run-cocoon.sh).
func defaultSeedPath() string {
	dir := os.Getenv("PERF_DIR")
	if dir == "" {
		dir = "/tmp/cocoon-perf"
	}
	return dir + "/state/seed.json"
}
