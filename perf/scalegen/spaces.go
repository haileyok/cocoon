package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/haileyok/cocoon/perf/internal/pclient"
	"github.com/haileyok/cocoon/perf/internal/records"
	"github.com/jcalabro/atmos"
)

// runSpaces adds spaces to a set through a running server's API, and to its seed
// file: the same ones, with the same members, keys and records, whatever the
// server. The records are written one at a time and in any order, as by members
// who are all active at once. (Their revs and tokens' times are the server's.)
func runSpaces(args []string) error {
	fs := flag.NewFlagSet("spaces", flag.ExitOnError)
	base := fs.String("base", "http://127.0.0.1:2583", "")
	seedPath := fs.String("seed", "", "")
	share := fs.Float64("share", 0.01, "of the accounts have a space")
	members := fs.Int("members", 5, "members of each, besides the owner")
	each := fs.Int("records", 50, "records that each member writes")
	workers := fs.Int("workers", 32, "")
	_ = fs.Parse(args)
	seed, err := pclient.LoadSeed(*seedPath)
	if err != nil {
		return err
	}
	if len(seed.Spaces) > 0 {
		return fmt.Errorf("the set has spaces")
	}
	var accounts []*pclient.Account
	for _, a := range seed.Accounts {
		if a.Kind != "big" && a.Records >= 5 {
			accounts = append(accounts, a)
		}
	}
	r := rand.New(rand.NewPCG(5, 6))
	r.Shuffle(len(accounts), func(i, j int) { accounts[i], accounts[j] = accounts[j], accounts[i] })
	n := int(*share * float64(len(seed.Accounts)))
	if n > len(accounts) || *members >= len(accounts) {
		return fmt.Errorf("not enough accounts")
	}
	const spaceType, collection = "com.example.group", "com.example.spaceRecord"
	type job struct {
		sp     *pclient.Space
		member *pclient.Account
		n      int
	}
	var jobs []job
	seed.Spaces = make([]*pclient.Space, n)
	for i := range n {
		owner := accounts[i]
		sp := &pclient.Space{Authority: owner.DID, Collection: collection, Records: *each, Members: []string{owner.DID}}
		in := []*pclient.Account{owner}
		for len(in) <= *members {
			m := accounts[r.IntN(len(accounts))]
			if !contains(sp.Members, m.DID) {
				in, sp.Members = append(in, m), append(sp.Members, m.DID)
			}
		}
		for _, m := range in {
			for range *each {
				jobs = append(jobs, job{sp, m, 0})
			}
		}
		seed.Spaces[i] = sp
	}
	r.Shuffle(len(jobs), func(i, j int) { jobs[i], jobs[j] = jobs[j], jobs[i] })
	for i := range jobs {
		jobs[i].n = i
	}
	c := pclient.New(*base, *workers)
	ctx := context.Background()
	if err := parallel(*workers, n, func(i int) error {
		owner, sp := accounts[i], seed.Spaces[i]
		var made struct{ Space string }
		if _, err := c.Do(ctx, pclient.Req{NSID: "com.atproto.space.createSpace", Token: owner.AccessJwt, Body: map[string]any{
			"spaceType": spaceType, "skey": fmt.Sprintf("scale-%d", i), "policy": map[string]any{"$type": "com.atproto.memberspace.policy"},
		}}, &made); err != nil {
			return fmt.Errorf("createSpace: %w", err)
		}
		sp.URI = made.Space
		var ms []map[string]any
		for _, did := range sp.Members[1:] {
			ms = append(ms, map[string]any{"did": did, "read": true, "write": true})
		}
		_, err := c.Do(ctx, pclient.Req{Method: http.MethodPost, NSID: "com.atproto.memberspace.putMembers", Token: owner.AccessJwt, Body: map[string]any{"space": sp.URI, "members": ms}}, nil)
		return err
	}); err != nil {
		return err
	}
	began := time.Now()
	var done atomic.Int64
	if err := parallel(*workers, len(jobs), func(i int) error {
		j := jobs[i]
		jr := rand.New(rand.NewPCG(7, uint64(j.n)))
		value := records.SpaceRecord(jr, collection)
		value["createdAt"] = iso(1_790_000_000_000_000 + int64(j.n)*1000)
		write := map[string]any{"$type": "com.atproto.space.applyWrites#create", "collection": collection,
			"rkey": atmos.NewTID(1_790_000_000_000_000+int64(j.n)*1000, 1).String(), "value": value}
		if _, err := c.Do(ctx, pclient.Req{NSID: "com.atproto.space.applyWrites", Token: j.member.AccessJwt, Body: map[string]any{
			"space": j.sp.URI, "repo": j.member.DID, "writes": []any{write},
		}}, nil); err != nil {
			return fmt.Errorf("space applyWrites by %s: %w", j.member.Handle, err)
		}
		if k := done.Add(1); k%20000 == 0 {
			log.Printf("spaces: %d of %d records, %.0f/s", k, len(jobs), float64(k)/time.Since(began).Seconds())
		}
		return nil
	}); err != nil {
		return err
	}
	log.Printf("spaces: %d, with %d records of %d members each, in %s", n, *each, *members+1, time.Since(began).Round(time.Second))
	return seed.Save(*seedPath)
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
