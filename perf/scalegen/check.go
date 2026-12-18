package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/perf/internal/pclient"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/crypto"
)

// runCheck asks a running server for what scalegen gave it:
//
//   - the repos, through com.atproto.sync.getRepo. Each is checked (tree,
//     signature, number of records) and written to -out as a line with its head,
//     tree root and a hash of its keys and records. Both servers' files are the
//     same if they have the same data;
//   - the event log from its start, every commit of which has to decode;
//   - with -write, for a sample of accounts: refreshSession, a write and a delete
//     with the new token and with the one from the seed file, reading the record
//     back, the repo after that, and the two events. A few sign in by password.
func runCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	base := fs.String("base", "http://127.0.0.1:2583", "")
	seedPath := fs.String("seed", "", "")
	out := fs.String("out", "", "file for a line about each repo")
	repos := fs.Int("repos", 0, "how many repos to fetch: the largest 100 and others at random (0: all)")
	write := fs.Int("write", 0, "how many accounts to write to")
	dids := fs.String("directory", "", "plc-ops.jsonl, for the signing keys")
	workers := fs.Int("workers", 16, "")
	_ = fs.Parse(args)
	seed, err := pclient.LoadSeed(*seedPath)
	if err != nil {
		return err
	}
	keys, err := signingKeys(*dids)
	if err != nil {
		return err
	}
	c := &checker{c: pclient.New(*base, *workers), keys: keys}
	ctx := context.Background()
	if *out != "" {
		chosen := slices.Clone(seed.Accounts)
		if *repos > 0 && *repos < len(chosen) {
			slices.SortStableFunc(chosen, func(a, b *pclient.Account) int { return b.Records - a.Records })
			rest := chosen[min(100, *repos):]
			// The same ones for both servers.
			rand.New(rand.NewPCG(1, 2)).Shuffle(len(rest), func(i, j int) { rest[i], rest[j] = rest[j], rest[i] })
			chosen = chosen[:*repos]
		}
		lines := make([]string, len(chosen))
		var records, size atomic.Int64
		t := time.Now()
		if err := parallel(*workers, len(chosen), func(i int) error {
			l, err := c.repo(ctx, chosen[i])
			if err != nil {
				return fmt.Errorf("%s: %w", chosen[i].DID, err)
			}
			lines[i] = l.line
			records.Add(int64(l.records))
			size.Add(int64(l.size))
			return nil
		}); err != nil {
			return err
		}
		slices.Sort(lines)
		if err := os.WriteFile(*out, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			return err
		}
		log.Printf("repos: %d, %d records, %d MB, all valid and signed, in %s", len(lines), records.Load(), size.Load()/1e6, time.Since(t).Round(time.Second))
	}
	cursor, n, err := c.backfill(*base)
	if err != nil {
		return fmt.Errorf("the event log: %w", err)
	}
	log.Printf("events: %d, up to seq %d, all decoded", n, cursor)
	if *write > 0 {
		return c.writes(ctx, *base, seed, *write, *workers, cursor)
	}
	return nil
}

type checker struct {
	c    *pclient.Client
	keys map[string]string
}

func parallel(workers, n int, do func(i int) error) error {
	var next atomic.Int64
	var mu sync.Mutex
	var failed []error
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				if err := do(i); err != nil {
					mu.Lock()
					failed = append(failed, err)
					mu.Unlock()
				}
			}
		})
	}
	wg.Wait()
	if len(failed) > 0 {
		return fmt.Errorf("%d of %d failed, the first: %w", len(failed), n, failed[0])
	}
	return nil
}

type repoLine struct {
	line          string
	records, size int
}

func (c *checker) repo(ctx context.Context, a *pclient.Account) (*repoLine, error) {
	var car []byte
	if _, err := c.c.Do(ctx, pclient.Req{NSID: "com.atproto.sync.getRepo", Params: url.Values{"did": {a.DID}}}, &car); err != nil {
		return nil, err
	}
	im, err := repocore.ReadImport(ctx, car, a.DID)
	if err != nil {
		return nil, err
	}
	key, err := crypto.ParsePublicDIDKey(c.keys[a.DID])
	if err != nil {
		return nil, err
	}
	if err := im.Commit.VerifySignature(key); err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	head, err := carutil.NewReader(bytes.NewReader(car))
	if err != nil {
		return nil, err
	}
	h, records := sha256.New(), 0
	err = im.Leaves(func(key string, c cbor.CID) error {
		data, err := im.GetBlock(c)
		if err != nil {
			return err
		}
		if cbor.ComputeCID(cbor.CodecDagCBOR, data) != c {
			return fmt.Errorf("%s does not match its CID", key)
		}
		fmt.Fprintf(h, "%s %s %d\n", key, c.String(), len(data))
		h.Write(data)
		records++
		return nil
	})
	if err != nil {
		return nil, err
	}
	if records != a.Records {
		return nil, fmt.Errorf("%d records, want %d", records, a.Records)
	}
	used, sent := 1, -1 // the commit; the CAR's header
	for range im.Blocks() {
		used++
	}
	for rest := car; len(rest) > 0; sent++ {
		size, n := binary.Uvarint(rest)
		rest = rest[n+int(size):] // ReadImport has checked them
	}
	if used != sent {
		return nil, fmt.Errorf("%d blocks, but the repo has %d", sent, used)
	}
	return &repoLine{fmt.Sprintf("%s %s %s %s %d %d %x", a.DID, im.Commit.Rev, head.Roots[0].String(), im.Commit.Data.String(), records, sent, h.Sum(nil)), records, len(car)}, nil
}

func signingKeys(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	keys := map[string]string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		_, rest, ok := strings.Cut(sc.Text(), `"did":"`)
		did, _, ok2 := strings.Cut(rest, `"`)
		_, key, ok3 := strings.Cut(sc.Text(), `"atproto":"`)
		key, _, ok4 := strings.Cut(key, `"`)
		if !ok || !ok2 || !ok3 || !ok4 {
			return nil, fmt.Errorf("%s: can't read %.200s", path, sc.Text())
		}
		keys[did] = key
	}
	return keys, sc.Err()
}

// frame is what the checks need of an event.
type frame struct {
	typ, did, rev string
	seq           int64
	paths         []string
}

func readFrame(b []byte) (*frame, error) {
	n, err := cbor.SkipValue(b, 0)
	if err != nil {
		return nil, err
	}
	header, err := cbor.Unmarshal(b[:n])
	if err != nil {
		return nil, err
	}
	body, err := cbor.Unmarshal(b[n:])
	if err != nil {
		return nil, err
	}
	h, ok := header.(map[string]any)
	m, ok2 := body.(map[string]any)
	if !ok || !ok2 {
		return nil, errors.New("not a frame")
	}
	f := &frame{}
	f.typ, _ = h["t"].(string)
	f.seq, _ = m["seq"].(int64)
	f.rev, _ = m["rev"].(string)
	f.did, _ = m["did"].(string)
	if f.typ == "" {
		return nil, fmt.Errorf("an error frame: %v", m)
	}
	if f.typ != "#commit" {
		return f, nil
	}
	f.did, _ = m["repo"].(string)
	blocks, _ := m["blocks"].([]byte)
	if len(blocks) == 0 {
		return nil, errors.New("a commit without blocks")
	}
	ops, _ := m["ops"].([]any)
	for _, o := range ops {
		op, _ := o.(map[string]any)
		path, _ := op["path"].(string)
		action, _ := op["action"].(string)
		f.paths = append(f.paths, action+" "+path)
	}
	return f, nil
}

func dial(base string, cursor int64) (*websocket.Conn, error) {
	u := strings.Replace(base, "http", "ws", 1) + fmt.Sprintf("/xrpc/com.atproto.sync.subscribeRepos?cursor=%d", cursor)
	conn, resp, err := websocket.DefaultDialer.Dial(u, http.Header{})
	if resp != nil && err != nil {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("%w: %s", err, b)
	}
	return conn, err
}

// backfill reads the event log until no event comes for two seconds.
func (c *checker) backfill(base string) (int64, int, error) {
	conn, err := dial(base, 0)
	if err != nil {
		return 0, 0, err
	}
	defer conn.Close()
	var last int64
	for n := 0; ; n++ {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, b, err := conn.ReadMessage()
		if err != nil {
			if n == 0 || !strings.Contains(err.Error(), "timeout") {
				return last, n, err
			}
			return last, n, nil
		}
		f, err := readFrame(b)
		if err != nil {
			return last, n, err
		}
		if f.typ == "#info" {
			continue
		}
		if f.seq <= last {
			return last, n, fmt.Errorf("seq %d after %d", f.seq, last)
		}
		last = f.seq
	}
}

func (c *checker) writes(ctx context.Context, base string, seed *pclient.Seed, n, workers int, cursor int64) error {
	conn, err := dial(base, cursor)
	if err != nil {
		return err
	}
	defer conn.Close()
	var mu sync.Mutex
	seen := map[string]int{}
	go func() {
		for {
			_, b, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if f, err := readFrame(b); err == nil {
				mu.Lock()
				for _, p := range f.paths {
					seen[f.did+" "+p]++
				}
				mu.Unlock()
			}
		}
	}()
	accounts := slices.Clone(seed.Accounts)
	rand.New(rand.NewPCG(3, 4)).Shuffle(len(accounts), func(i, j int) { accounts[i], accounts[j] = accounts[j], accounts[i] })
	accounts = accounts[:min(n, len(accounts))]
	var want []string
	tids := &pclient.TIDs{}
	err = parallel(workers, len(accounts), func(i int) error {
		a := *accounts[i]
		fail := func(what string, err error) error { return fmt.Errorf("%s %s: %w", a.DID, what, err) }
		var session struct{ AccessJwt, RefreshJwt, Did string }
		if _, err := c.c.Do(ctx, pclient.Req{Method: http.MethodPost, NSID: "com.atproto.server.refreshSession", Token: a.Refresh}, &session); err != nil {
			return fail("refreshSession", err)
		}
		if session.Did != a.DID || session.RefreshJwt == "" {
			return fail("refreshSession", fmt.Errorf("answered %+v", session))
		}
		for _, token := range []string{session.AccessJwt, a.AccessJwt} {
			if token == "" {
				return fail("token", errors.New("none"))
			}
			rkey := tids.Next()
			path := "app.bsky.feed.post/" + rkey
			record := map[string]any{"$type": "app.bsky.feed.post", "text": "written after the snapshot", "createdAt": time.Now().UTC().Format("2006-01-02T15:04:05.000Z")}
			var made struct{ Uri, Cid string }
			if _, err := c.c.Do(ctx, pclient.Req{NSID: "com.atproto.repo.createRecord", Token: token, Body: map[string]any{"repo": a.DID, "collection": "app.bsky.feed.post", "rkey": rkey, "record": record}}, &made); err != nil {
				return fail("createRecord", err)
			}
			var got struct{ Cid string }
			if _, err := c.c.Do(ctx, pclient.Req{NSID: "com.atproto.repo.getRecord", Params: url.Values{"repo": {a.DID}, "collection": {"app.bsky.feed.post"}, "rkey": {rkey}}}, &got); err != nil || got.Cid != made.Cid {
				return fail("getRecord", fmt.Errorf("%q, want %q: %w", got.Cid, made.Cid, err))
			}
			a.Records++
			if _, err := c.repo(ctx, &a); err != nil {
				return fail("getRepo after a write", err)
			}
			if _, err := c.c.Do(ctx, pclient.Req{NSID: "com.atproto.repo.deleteRecord", Token: token, Body: map[string]any{"repo": a.DID, "collection": "app.bsky.feed.post", "rkey": rkey}}, nil); err != nil {
				return fail("deleteRecord", err)
			}
			mu.Lock()
			want = append(want, a.DID+" create "+path, a.DID+" delete "+path)
			mu.Unlock()
			a.Records--
		}
		// Deleting one of the records that came with the snapshot.
		if len(a.Sample) > 0 {
			s := a.Sample[0]
			if _, err := c.c.Do(ctx, pclient.Req{NSID: "com.atproto.repo.deleteRecord", Token: session.AccessJwt, Body: map[string]any{"repo": a.DID, "collection": s[0], "rkey": s[1]}}, nil); err != nil {
				return fail("deleteRecord of "+s[0], err)
			}
			a.Records--
			mu.Lock()
			want = append(want, a.DID+" delete "+s[0]+"/"+s[1])
			mu.Unlock()
		}
		if _, err := c.repo(ctx, &a); err != nil {
			return fail("getRepo after deletes", err)
		}
		if i%10 == 0 {
			a.Refresh = ""
			if err := c.c.Login(ctx, &a); err != nil {
				return fail("sign-in by password", err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	time.Sleep(2 * time.Second)
	mu.Lock()
	defer mu.Unlock()
	missing := 0
	for _, w := range want {
		if seen[w] != 1 {
			missing++
		}
	}
	if missing > 0 {
		return fmt.Errorf("%d of %d events did not come once", missing, len(want))
	}
	log.Printf("writes: %d accounts refreshed their session, wrote, read and deleted with both tokens; %d events came", len(accounts), len(want))
	return nil
}
