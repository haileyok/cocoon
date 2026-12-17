package main

import (
	"cmp"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"
	"sync/atomic"
	"time"

	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/perf/internal/pclient"
	"github.com/jcalabro/atmos/cbor"
)

// runReplay gives a set's history to a running, empty server through its API:
// the accounts sign up, and all their writes follow in the order of time, as
// fast as the server takes them. It shows how a server's own database differs
// from the one that make wrote. It is for small sets without imports.
func runReplay(args []string) error {
	fs := flag.NewFlagSet("replay", flag.ExitOnError)
	base := fs.String("base", "http://127.0.0.1:2583", "")
	about := fs.String("scale", "", "the set's scale.json")
	workers := fs.Int("workers", 64, "")
	_ = fs.Parse(args)
	b, err := os.ReadFile(*about)
	if err != nil {
		return err
	}
	var set struct{ Params params }
	if err := json.Unmarshal(b, &set); err != nil {
		return err
	}
	m := newModel(set.Params)
	if m.ImportShare > 0 {
		return fmt.Errorf("the set has imported accounts: make it with -import-share 0")
	}
	var history recorded
	for i := range m.accts {
		if _, err := m.replayAccount(&m.accts[i], &history); err != nil {
			return err
		}
	}
	slices.SortFunc(history, func(a, b step) int { return cmp.Or(cmp.Compare(a.t, b.t), cmp.Compare(a.acct, b.acct)) })

	c := pclient.New(*base, *workers)
	made := make([]pclient.Account, len(m.accts))
	lanes := make([]chan step, *workers)
	for i := range lanes {
		lanes[i] = make(chan step, 1)
	}
	began := time.Now()
	var done atomic.Int64
	go func() {
		for _, s := range history {
			lanes[s.acct%*workers] <- s
		}
		for _, l := range lanes {
			close(l)
		}
	}()
	err = parallel(*workers, *workers, func(i int) error {
		var failed error
		for s := range lanes[i] {
			if failed == nil {
				failed = m.send(c, &made[s.acct], s)
			}
			done.Add(1)
		}
		return failed
	})
	log.Printf("replayed %d commits of %d accounts, %.0f/s", done.Load(), len(m.accts), float64(done.Load())/time.Since(began).Seconds())
	return err
}

type step struct {
	t       int64
	acct    int
	genesis bool
	changes []change
	uploads []blob
}

// recorded keeps a history in memory.
type recorded []step

func (r *recorded) created(a *account, c *commit) error {
	*r = append(*r, step{t: c.t, acct: a.idx, genesis: true})
	return nil
}

func (r *recorded) commit(a *account, c *commit) error {
	*r = append(*r, step{t: c.t, acct: a.idx, changes: c.changes, uploads: c.uploads})
	return nil
}

// asJSON writes links as JSON does. The records have no bytes.
func asJSON(v any) any {
	switch v := v.(type) {
	case cbor.CID:
		return map[string]string{"$link": v.String()}
	case map[string]any:
		for k := range v {
			v[k] = asJSON(v[k])
		}
	case []any:
		for i := range v {
			v[i] = asJSON(v[i])
		}
	}
	return v
}

func (m *model) send(c *pclient.Client, to *pclient.Account, s step) error {
	ctx := context.Background()
	a := &m.accts[s.acct]
	if s.genesis {
		var out struct{ Did, AccessJwt string }
		_, err := c.Do(ctx, pclient.Req{NSID: "com.atproto.server.createAccount", Body: map[string]string{"handle": a.handle, "email": a.email(), "password": accountPassword}}, &out)
		to.DID, to.Token = out.Did, out.AccessJwt
		return err
	}
	for _, b := range s.uploads {
		if _, err := c.Do(ctx, pclient.Req{Method: http.MethodPost, NSID: "com.atproto.repo.uploadBlob", RawBody: m.blobData(a, b.n), ContentType: "image/jpeg", Token: to.Token}, nil); err != nil {
			return fmt.Errorf("uploadBlob: %w", err)
		}
	}
	for _, ch := range s.changes {
		body := map[string]any{"repo": to.DID, "collection": ch.rec.collection, "rkey": ch.rec.rkey}
		nsid := "com.atproto.repo.deleteRecord"
		if !ch.del {
			v, err := lexdata.DecodeCBOR(ch.rec.value)
			if err != nil {
				return err
			}
			body["record"] = asJSON(v)
			nsid = "com.atproto.repo.createRecord"
			if ch.update {
				nsid = "com.atproto.repo.putRecord"
			}
		}
		if _, err := c.Do(ctx, pclient.Req{NSID: nsid, Body: body, Token: to.Token}, nil); err != nil {
			return fmt.Errorf("%s of %s/%s: %w", nsid, ch.rec.collection, ch.rec.rkey, err)
		}
	}
	return nil
}
