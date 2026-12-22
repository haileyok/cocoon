package main

import (
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/haileyok/cocoon/perf/internal/pclient"
)

func TestPickerFollowsWeights(t *testing.T) {
	for _, tc := range []struct {
		name    string
		weights []float64
		skew    float64
		want    []float64 // share of the picks
	}{
		{"none", []float64{0, 0, 0, 0}, 1, []float64{.25, .25, .25, .25}},
		{"skewed", []float64{6, 0, 3, 1}, 1, []float64{.6, 0, .3, .1}},
		{"last without weight", []float64{1, 1, 0}, 1, []float64{.5, .5, 0}},
		{"less skewed", []float64{9, 1}, 0.5, []float64{.75, .25}},
		{"ignored", []float64{6, 0, 3, 1}, 0, []float64{.25, .25, .25, .25}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var accounts []*pclient.Account
			index := map[*pclient.Account]int{}
			for i, w := range tc.weights {
				a := &pclient.Account{Weight: w}
				accounts, index[a] = append(accounts, a), i
			}
			p, r, n := newPicker(accounts, tc.skew), rand.New(rand.NewPCG(1, 2)), 100_000
			got := make([]float64, len(accounts))
			for range n {
				got[index[p.pick(r)]] += 1 / float64(n)
			}
			for i := range got {
				if math.Abs(got[i]-tc.want[i]) > 0.01 || (tc.want[i] == 0) != (got[i] == 0) {
					t.Errorf("shares %.3f, want %.3f", got, tc.want)
					break
				}
			}
		})
	}
}

func TestShuffledFollowsWeights(t *testing.T) {
	heavy, light, none := &pclient.Account{Weight: 9}, &pclient.Account{Weight: 1}, &pclient.Account{}
	p := newPicker([]*pclient.Account{light, none, heavy}, 1)
	first := map[*pclient.Account]int{}
	const n = 20_000
	r := rand.New(rand.NewPCG(1, 2))
	for range n {
		got := p.shuffled(r)
		if len(got) != 3 || got[2] != none {
			t.Fatalf("%d accounts, want 3 with the one without weight last", len(got))
		}
		first[got[0]]++
	}
	if share := float64(first[heavy]) / n; math.Abs(share-0.9) > 0.02 {
		t.Errorf("the heavy account came first in %.3f of the orders, want 0.9", share)
	}
}

func TestLoadKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys")
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("did:plc:a app.bsky.feed.post 1\ndid:plc:b app.bsky.feed.like 2\ndid:plc:c app.bsky.feed.post 3\n")
	if keys, err := loadKeys(path, 0); err != nil || len(keys) != 3 || keys[1] != (knownRecord{did: "did:plc:b", collection: "app.bsky.feed.like", rkey: "2"}) {
		t.Errorf("got %v, %v", keys, err)
	}
	if keys, err := loadKeys(path, 2); err != nil || len(keys) != 2 {
		t.Errorf("with a limit of 2: got %d keys, %v", len(keys), err)
	}
	write("did:plc:a app.bsky.feed.post\n")
	if _, err := loadKeys(path, 0); err == nil {
		t.Error("a line without rkey was accepted")
	}
}
