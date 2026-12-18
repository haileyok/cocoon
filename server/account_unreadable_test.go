package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/firehose"
	"gorm.io/gorm"
)

// secretText is in every record of the account that is deleted.
const secretText = "nobody may read this any more"

// finishWholeDeletion removes all that a deleted account left.
func finishWholeDeletion(s *Server, ctx context.Context, did string) error {
	return errors.Join(s.finishAccountDeletion(ctx, did), s.removeDeletedEvents(ctx))
}

// TestDeletedAccountCantBeRead: what a deleted account left can take hours to remove,
// and the server can stop at any point of that. All reads and the firehose have to answer
// from the first moment on as they do once nothing is left. So this stops the deletion after
// every statement that removes something, and tries them all, as everyone who could read
// something before.
func TestDeletedAccountCantBeRead(t *testing.T) {
	batch := accountDeletionBatch
	accountDeletionBatch = 2
	t.Cleanup(func() { accountDeletionBatch = batch })
	ctx := context.Background()
	n := newSpaceNet(t)
	p := n.newPDS()
	passport := p.s.passport
	p.s.attachPlcClient(t, newPlcTestServer(t))
	p.s.passport = passport
	alice, bob := p.createActor("alice"), p.createActor("bob") // alice goes

	const post = "app.bsky.feed.post"
	blob, blobCid := spaceBlobsUpload(t, alice, []byte("alice's picture, "+secretText))
	var uri, recordCid string
	for i := range 3 {
		for _, a := range []*actor{alice, bob} {
			record := map[string]any{"$type": post, "text": fmt.Sprint(secretText, " ", i), "createdAt": "2024-01-01T00:00:00Z"}
			if a == alice {
				record["embed"] = map[string]any{"$type": "app.bsky.embed.images", "images": []any{map[string]any{"alt": "", "image": blob}}}
			} else {
				record["text"] = "bob's"
			}
			res := mustOK(t, a.post("com.atproto.repo.createRecord", map[string]any{"repo": a.did, "collection": post, "record": record}))
			if a == alice {
				uri, recordCid = res.str("uri"), res.str("cid")
			}
		}
	}
	// Alice writes to her own space and to bob's.
	hers := createSpace(t, alice, spaceOpts{skey: "hers", members: []*actor{bob}})
	his := createSpace(t, bob, spaceOpts{skey: "his", members: []*actor{alice}})
	privateBlob, privateCid := spaceBlobsUpload(t, alice, []byte("alice's private picture, "+secretText))
	for _, sp := range []string{hers, his} {
		for i := range 3 {
			mustOK(t, doWrite(alice, sp, writeOpts{rkey: fmt.Sprint("r", i), record: spaceBlobsRecord(secretText, privateBlob)}))
		}
		mustOK(t, doWrite(bob, sp, writeOpts{rkey: "bobs", text: "bob's"}))
	}
	credentials := map[string]*spaceCredential{hers: credentialFor(t, bob, p, hers), his: credentialFor(t, bob, p, his)}
	n.waitSpaceJobs()

	type request struct {
		nsid   string
		params url.Values
		as     string
	}
	var requests []request
	for _, r := range p.s.echo.Routes() {
		nsid, xrpc := strings.CutPrefix(r.Path, "/xrpc/")
		// The pages for signing in need a cookie, whose session went with the account. The
		// health check has counts, and keeps them for a while.
		if r.Method != http.MethodGet || !xrpc || nsid == "com.atproto.sync.subscribeRepos" || nsid == "_health" || strings.Contains(nsid, ":") {
			continue
		}
		sets := []url.Values{{
			"did": {alice.did}, "repo": {alice.did}, "actor": {alice.did}, "dids": {alice.did, bob.did}, "handle": {"alice.test"},
			"uri": {uri}, "collection": {post}, "rkey": {lastSegment(uri)}, "cids": {recordCid},
		}}
		switch {
		case strings.HasPrefix(nsid, "com.atproto.space.") || strings.HasPrefix(nsid, "com.atproto.memberspace."):
			sets = nil
			for _, sp := range []string{hers, his} {
				sets = append(sets, url.Values{"space": {sp}, "repo": {alice.did}, "collection": {testCollection}, "rkey": {"r0"}})
			}
			if nsid == "com.atproto.space.listSpaces" {
				sets = []url.Values{{}, {"spaceDid": {alice.did}}}
			}
		case nsid == "com.atproto.admin.getSubjectStatus":
			sets = []url.Values{{"did": {alice.did}}, {"uri": {uri}}, {"did": {alice.did}, "blob": {blobCid}}}
		}
		for _, params := range sets {
			if strings.HasSuffix(nsid, ".getBlob") {
				params["cid"] = []string{map[bool]string{true: blobCid, false: privateCid}[len(sets) == 1]}
			}
			for _, as := range []string{"nobody", "the operator", "bob", "alice", "bob's credential"} {
				if as != "bob's credential" || params.Has("space") {
					requests = append(requests, request{nsid, params, as})
				}
			}
		}
	}
	volatile := regexp.MustCompile(`eyJ[\w-]+\.[\w-]+\.[\w-]+|20\d\d-[\d-]+T[\d:.]+Z?`)
	ask := func(r request) string {
		params := maps.Clone(r.params)
		h := map[string]string{}
		switch r.as {
		case "the operator":
			h = basicAuth("admin", p.s.config.AdminPassword)
		case "bob":
			h = bob.auth()
		case "alice":
			h = alice.auth()
		case "bob's credential":
			q := map[string]string{}
			for k := range params {
				q[k] = params.Get(k)
			}
			res := credentials[q["space"]].get(t, p, r.nsid, q)
			return fmt.Sprint(res.status, " ", volatile.ReplaceAllString(string(res.raw), "…"))
		}
		req, err := http.NewRequest(http.MethodGet, p.url+"/xrpc/"+r.nsid+"?"+params.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range h {
			req.Header.Set(k, v)
		}
		res, err := n.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(res.StatusCode, " ", volatile.ReplaceAllString(string(body), "…"))
	}
	// replay is what a consumer gets that has seen everything up to since.
	replay := func(since int64) (got []string) {
		t.Helper()
		if err := p.s.evtpersister.Playback(ctx, since, func(e *firehose.Event) error {
			typ, did, data, err := e.MarshalStored()
			if err == nil && did == alice.did {
				got = append(got, fmt.Sprintf("%d %s, %d bytes, the text in it: %v", e.Sequence(), typ, len(data), strings.Contains(string(data), secretText)))
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return got
	}
	type state struct {
		at      string
		answers []string
		replays [2][]string
	}
	var middle int64 // of alice's events
	look := func(at string) state {
		st := state{at: at, replays: [2][]string{replay(0), replay(middle)}}
		for _, r := range requests {
			st.answers = append(st.answers, ask(r))
		}
		return st
	}
	if _, err := fmt.Sscan(replay(0)[0], &middle); err != nil {
		t.Fatal(err)
	}
	mustPack(t, p.s, alice.did, 3, false, 1)
	before := look("before")

	// The deletion waits for its turn, while this takes the steps one by one.
	release, err := p.s.accountDeletions.turn.lock(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	// A consumer that is already replaying has a page at most from before the deletion.
	rows := playbackRows
	playbackRows = 2
	var late []string
	first := true
	if err := p.s.evtpersister.Playback(ctx, 0, func(e *firehose.Event) error {
		typ, did, _, err := e.MarshalStored()
		if first {
			first = false
			err = errors.Join(err, p.s.deleteAccount(ctx, alice.did, nil))
		}
		if did == alice.did {
			late = append(late, typ)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	playbackRows = rows
	if len(late) == 0 || len(late) > 3 || late[len(late)-1] != firehose.TypeAccount {
		t.Errorf("a consumer that was replaying got %v, want at most a page of 2 and the deletion", late)
	}

	stopped := errors.New("stopped here")
	armed, removed := false, ""
	raw := p.s.db.Client().Callback().Raw()
	if err := errors.Join(
		raw.Before("gorm:raw").Register("test:stop", func(tx *gorm.DB) {
			if armed && removed != "" && strings.HasPrefix(tx.Statement.SQL.String(), "DELETE FROM") {
				_ = tx.AddError(stopped)
			}
		}),
		raw.After("gorm:raw").Register("test:removed", func(tx *gorm.DB) {
			if sql := tx.Statement.SQL.String(); armed && strings.HasPrefix(sql, "DELETE FROM") && tx.RowsAffected > 0 {
				removed = strings.Fields(sql)[2]
			}
		}),
	); err != nil {
		t.Fatal(err)
	}
	states := []state{look("before its turn")}
	tables := map[string]bool{}
	for done := false; !done; {
		armed, removed = true, ""
		err := finishWholeDeletion(p.s, ctx, alice.did)
		armed = false
		if err != nil && !errors.Is(err, stopped) {
			t.Fatal(err)
		}
		if done = err == nil; !done {
			tables[removed] = true
			states = append(states, look(fmt.Sprintf("step %d, after some of %s", len(states), removed)))
		}
	}
	release()
	deletionsDone(t, p.s)
	after := look("after")

	if len(after.replays[0]) != 1 || len(after.replays[1]) != 1 {
		t.Errorf("replays in the end: %v, want only the deletion", after.replays)
	}
	for _, table := range []string{"recent_blocks", "blocks", "records", "blobs", "event_records", "space_records", "space_record_oplogs"} {
		if !tables[table] {
			t.Errorf("never stopped in %s, only in %v", table, slices.Sorted(maps.Keys(tables)))
		}
	}
	// What the deletion changes is what this looks at.
	changed := map[string]bool{}
	for i, r := range requests {
		if strings.HasPrefix(before.answers[i], "200 ") && before.answers[i] != after.answers[i] {
			changed[r.nsid] = true
		}
		if strings.Contains(after.answers[i], secretText) || strings.HasPrefix(after.answers[i], "5") {
			t.Errorf("%s as %s in the end: %.200q", r.nsid, r.as, after.answers[i])
		}
	}
	for _, nsid := range []string{
		"com.atproto.identity.resolveHandle", "com.atproto.admin.getAccountInfo", "com.atproto.admin.getAccountInfos",
		"com.atproto.repo.describeRepo", "com.atproto.repo.getRecord", "com.atproto.repo.listRecords", "com.atproto.server.getSession",
		"com.atproto.sync.getBlob", "com.atproto.sync.getBlocks", "com.atproto.sync.getCheckout", "com.atproto.sync.getHead", "com.atproto.sync.getLatestCommit",
		"com.atproto.sync.getRecord", "com.atproto.sync.getRepo", "com.atproto.sync.getRepoStatus", "com.atproto.sync.listBlobs", "com.atproto.sync.listRepos",
		"com.atproto.space.getBlob", "com.atproto.space.getLatestCommit", "com.atproto.space.getRecord", "com.atproto.space.getRepo", "com.atproto.space.getSpace",
		"com.atproto.space.listBlobs", "com.atproto.space.listRecords", "com.atproto.space.listRepoOps", "com.atproto.space.listSpaces",
	} {
		if !changed[nsid] {
			t.Errorf("%s answered nothing that the deletion took away", nsid)
		}
		delete(changed, nsid)
	}
	t.Logf("%d requests at %d points; the deletion also changes %v", len(requests), len(states), slices.Sorted(maps.Keys(changed)))
	seen := map[string]bool{}
	for _, st := range states {
		for i, since := range []string{"from the start", "from the middle of the account's events"} {
			if got, want := fmt.Sprint(st.replays[i]), fmt.Sprint(after.replays[i]); got != want && !seen[since] {
				seen[since] = true
				t.Errorf("%s, a replay %s: %s\nwant %s", st.at, since, got, want)
			}
		}
		for i, r := range requests {
			if key := fmt.Sprint(r.nsid, r.params, r.as); st.answers[i] != after.answers[i] && !seen[key] {
				seen[key] = true
				t.Errorf("%s, %s %v as %s: %.300q\nin the end it is %.300q", st.at, r.nsid, r.params, r.as, st.answers[i], after.answers[i])
			}
		}
	}
}
