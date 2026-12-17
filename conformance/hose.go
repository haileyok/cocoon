package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	comatproto "github.com/bluesky-social/indigo/api/atproto"
	"github.com/bluesky-social/indigo/atproto/repo"
	"github.com/coder/websocket"
)

const hoseNSID = "com.atproto.sync.subscribeRepos"

// hose keeps a subscribeRepos connection to one server and decodes every
// frame it sends.
type hose struct {
	mu     sync.Mutex
	frames []frame
	err    error
}

type frame struct {
	head, body map[string]any
	raw        []byte // the body, undecoded
	problem    string
}

func (s *Side) dial(ctx context.Context, query string) (*websocket.Conn, *http.Response, error) {
	u := "ws" + strings.TrimPrefix(s.Base, "http") + "/xrpc/" + hoseNSID
	if query != "" {
		u += "?" + query
	}
	c, resp, err := websocket.Dial(ctx, u, &websocket.DialOptions{Host: s.Host})
	if c != nil {
		c.SetReadLimit(-1)
	}
	return c, resp, err
}

func (s *Side) openHose(ctx context.Context) error {
	c, _, err := s.dial(ctx, "")
	if err != nil {
		return fmt.Errorf("subscribeRepos on %s: %w", s.Name, err)
	}
	s.hose = &hose{}
	go func() {
		for {
			_, b, err := c.Read(ctx)
			s.hose.mu.Lock()
			if err != nil {
				s.hose.err = err
				s.hose.mu.Unlock()
				return
			}
			s.hose.frames = append(s.hose.frames, decodeFrame(b))
			s.hose.mu.Unlock()
		}
	}()
	return nil
}

func decodeFrame(b []byte) frame {
	var f frame
	h, n, strict, err := decodeCBOR(b)
	if err != nil {
		f.problem = "header: " + err.Error()
		return f
	}
	f.head, _ = h.(map[string]any)
	f.raw = b[n:]
	body, m, strict2, err := decodeCBOR(f.raw)
	if err != nil {
		f.problem = "body: " + err.Error()
		return f
	}
	f.body, _ = body.(map[string]any)
	if strict = append(strict, strict2...); len(strict) > 0 {
		f.problem = "not canonical: " + strings.Join(strict, "; ")
	}
	if n+m != len(b) {
		f.problem += " trailing bytes"
	}
	return f
}

func (f frame) did() string {
	for _, k := range []string{"repo", "did"} {
		if s, ok := f.body[k].(string); ok {
			return s
		}
	}
	return ""
}

// frameTree renders a frame for comparison.
func (r *Run) frameTree(i int, where string, f frame) any {
	body := map[string]any{}
	for k, v := range f.body {
		if b, ok := v.(map[string]any); ok && k == "blocks" {
			if s, ok := b["$bytes"].(string); ok {
				if raw, err := base64.RawStdEncoding.DecodeString(s); err == nil {
					v = decodeCAR(raw, r.serverKeys, r.verifyCommit)
				}
			}
		}
		body[k] = v
	}
	// seq is the server's own counter, so only its type is compared. Order is
	// compared by the position of frames.
	if _, ok := body["seq"].(json.Number); ok {
		body["seq"] = "<seq>"
	}
	t := map[string]any{"header": any(f.head), "body": r.norm[i].value(where, "", body)}
	if f.problem != "" {
		t["problem"] = f.problem
	}
	if f.head["t"] == "#commit" {
		t["relay"] = relayVerdict(f.raw)
	}
	return t
}

// relayVerdict checks a #commit the way relays do. indigo finds the records
// in the tree, undoes the operations with nothing but the blocks in the event,
// and expects prevData to come out.
func relayVerdict(raw []byte) string {
	var c comatproto.SyncSubscribeRepos_Commit
	if err := c.UnmarshalCBOR(bytes.NewReader(raw)); err != nil {
		return "can't be decoded: " + err.Error()
	}
	if _, err := repo.VerifyCommitMessage(context.Background(), &c); err != nil {
		return "rejected: " + err.Error()
	}
	// indigo lets these through without the check.
	if c.PrevData == nil {
		return "accepted, but there is no prevData to check against"
	}
	for _, op := range c.Ops {
		if op.Action != "create" && op.Prev == nil {
			return "accepted, but an op has no prev, so it can't be undone"
		}
	}
	return "accepted"
}

// Events compares everything both firehoses emitted for this scenario's
// accounts since the last call. A write to a fence account proves that
// everything before it has been delivered.
func (r *Run) Events(step string) { r.events(step, true) }

// NoEvents is Events where the reference should have emitted nothing. The
// fence shows that the firehose works.
func (r *Run) NoEvents(step string) { r.events(step, false) }

func (r *Run) events(step string, some bool) {
	var got [2][]frame
	cids := [2]map[string]bool{{}, {}}
	for i, s := range r.env.sides {
		if err := r.fence(i); err != nil {
			r.harnessError(step, "firehose of %s: %v", s.Name, err)
			return
		}
		s.hose.mu.Lock()
		frames := s.hose.frames[r.hoseAt[i]:]
		r.hoseAt[i] = len(s.hose.frames)
		s.hose.mu.Unlock()
		for _, f := range frames {
			if r.mine(i, f.did()) {
				got[i] = append(got[i], f)
				collectCIDs(any(f.body), cids[i])
			}
		}
	}
	for c := range cids[0] {
		if cids[1][c] {
			r.shared[c] = true
		}
	}
	// Frames of each type are lined up by what they announce, so an event only
	// one server emits is one difference and doesn't shift the rest. The order
	// of types is compared on its own.
	trees := [2]map[string]any{{}, {}}
	var byType [2]map[string][]frame
	for i := range got {
		byType[i] = map[string][]frame{}
		order := []string{}
		for _, f := range got[i] {
			t := fmt.Sprint(f.head["t"])
			byType[i][t] = append(byType[i][t], f)
			order = append(order, t)
		}
		trees[i]["order"] = strings.Join(order, ", ")
	}
	types := maps.Clone(byType[0])
	maps.Copy(types, byType[1])
	for _, t := range sortedKeys(types) {
		var about [2][]string
		for i := range about {
			for _, f := range byType[i][t] {
				about[i] = append(about[i], r.about(i, f))
			}
		}
		for n, at := range align(about[0], about[1]) {
			name := fmt.Sprintf("%s %d", t, n+1)
			for i := range at {
				if at[i] >= 0 {
					trees[i][name] = r.frameTree(i, step+"."+name, byType[i][t][at[i]])
				}
			}
		}
	}
	for i, s := range r.env.sides {
		if s.Kind == "ref" && (len(got[i]) > 0) != some {
			r.harnessError(step, "the reference emitted %d events, and the scenario expects %v", len(got[i]), map[bool]string{true: "some", false: "none"}[some])
		}
	}
	r.record(step, hoseNSID, len(got[0]), len(got[1]), r.pairs.diff(trees[0], trees[1]), "events emitted since the previous Events step")
}

// about sums up what a frame announces: whose account, and which records or
// which state.
func (r *Run) about(i int, f frame) string {
	who := ""
	for _, a := range r.accts {
		if r.vars[i][a+".did"] == f.did() {
			who = a
		}
	}
	out := []string{}
	ops, _ := f.body["ops"].([]any)
	for _, o := range ops {
		if o, ok := o.(map[string]any); ok {
			out = append(out, fmt.Sprint(o["action"], " ", o["path"]))
		}
	}
	slices.Sort(out)
	return fmt.Sprint(who, out, f.body["active"], f.body["status"])
}

// align lines up two lists by their longest common subsequence. Each result
// holds an index into a and one into b, -1 for none. What lies between two
// matches is paired in order, so two versions of one event meet.
func align(a, b []string) [][2]int {
	long := make([][]int, len(a)+1) // of a[i:] and b[j:]
	for i := range long {
		long[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				long[i][j] = long[i+1][j+1] + 1
			} else {
				long[i][j] = max(long[i+1][j], long[i][j+1])
			}
		}
	}
	var out [][2]int
	i, j, i0, j0 := 0, 0, 0, 0
	gap := func() {
		for ; i0 < i || j0 < j; i0, j0 = i0+1, j0+1 {
			p := [2]int{-1, -1}
			if i0 < i {
				p[0] = i0
			}
			if j0 < j {
				p[1] = j0
			}
			out = append(out, p)
		}
	}
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			gap()
			out = append(out, [2]int{i, j})
			i, j = i+1, j+1
			i0, j0 = i, j
		case j == len(b) || i < len(a) && long[i+1][j] >= long[i][j+1]:
			i++
		default:
			j++
		}
	}
	gap()
	return out
}

// record stores the outcome of a step that is not a plain HTTP exchange.
func (r *Run) record(step, endpoint string, a, b int, ds []Delta, req string) {
	r.steps = append(r.steps, stepStat{r.name, step, endpoint, a, b, len(ds) > 0})
	for _, d := range ds {
		r.findings = append(r.findings, Finding{Scenario: r.name, Step: step, Endpoint: endpoint, Delta: d, Request: req})
	}
}

type fenceAccount struct{ did, access string }

// fence writes to the runner's own account and waits for that commit to
// appear on the firehose.
func (r *Runner) fence(i int) error {
	r.fenceMu[i].Lock()
	defer r.fenceMu[i].Unlock()
	s, f := r.env.sides[i], r.fences[i]
	s.hose.mu.Lock()
	from := len(s.hose.frames)
	s.hose.mu.Unlock()
	body, _ := json.Marshal(map[string]any{"repo": f.did, "collection": "app.bsky.feed.post", "record": map[string]any{
		"$type": "app.bsky.feed.post", "text": "fence", "createdAt": "2026-01-01T00:00:00Z"}})
	resp := s.send("POST", "/xrpc/com.atproto.repo.createRecord", http.Header{
		"Content-Type": {"application/json"}, "Authorization": {"Bearer " + f.access}, "X-Forwarded-For": {r.freshIP()},
	}, body, true)
	if resp.Err != nil || resp.Status != 200 {
		return fmt.Errorf("fence write: %d %s %v", resp.Status, resp.Raw, resp.Err)
	}
	var out struct{ Commit struct{ Rev string } }
	if err := json.Unmarshal(resp.Raw, &out); err != nil {
		return err
	}
	for range 1000 {
		s.hose.mu.Lock()
		err := s.hose.err
		for _, fr := range s.hose.frames[from:] {
			if fr.body["rev"] == out.Commit.Rev && fr.did() == f.did {
				s.hose.mu.Unlock()
				return nil
			}
		}
		s.hose.mu.Unlock()
		if err != nil {
			return err
		}
		time.Sleep(5 * time.Millisecond)
	}
	return fmt.Errorf("the fence commit never arrived")
}

// mine reports whether a DID belongs to one of the scenario's accounts.
func (r *Run) mine(i int, did string) bool {
	for _, a := range r.accts {
		if did != "" && r.vars[i][a+".did"] == did {
			return true
		}
	}
	return false
}

// Subscribe opens a new connection with the given query on both servers and
// compares up to n frames, or the refusal, each sends.
func (r *Run) Subscribe(step, query string, n int) {
	var trees [2]any
	for i, s := range r.env.sides {
		q, err := r.expand(i, query)
		if err != nil {
			r.skip(step, err.Error())
			return
		}
		trees[i] = r.subscribeOnce(i, s, step, q, n)
	}
	r.record(step, hoseNSID, 0, 0, r.pairs.diff(trees[0], trees[1]), hoseNSID+"?"+query)
}

// A frame whose account is outside the scenario is reduced to its type.
func (r *Run) subscribeOnce(i int, s *Side, step, q string, n int) any {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	c, resp, err := s.dial(ctx, q)
	if err != nil {
		t := map[string]any{"upgrade": "refused"}
		if resp != nil {
			t["status"] = json.Number(fmt.Sprint(resp.StatusCode))
		}
		return t
	}
	defer func() { _ = c.CloseNow() }()
	frames := []any{}
	for len(frames) < n {
		_, b, err := c.Read(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return map[string]any{"frames": frames, "then": "silence"}
			}
			return map[string]any{"frames": frames, "then": fmt.Sprintf("closed %d", websocket.CloseStatus(err))}
		}
		f := decodeFrame(b)
		if f.body["seq"] != nil && !r.mine(i, f.did()) {
			frames = append(frames, map[string]any{"header": f.head, "body": "(another scenario's event)"})
			continue
		}
		frames = append(frames, r.frameTree(i, fmt.Sprintf("%s.frame[%d]", step, len(frames)), f))
	}
	return map[string]any{"frames": frames, "then": "more"}
}
