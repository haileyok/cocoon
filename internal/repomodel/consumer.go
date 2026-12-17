package repomodel

import (
	"fmt"
	"maps"
	"strings"
	"time"

	"gitlab.com/yawning/secp256k1-voi/secec"
)

// RepoOp is one op of a #commit. CID is "" for a delete, Prev for a create.
type RepoOp struct {
	Action, Path string
	CID, Prev    CID
}

// Replica is what a consumer knows of one account from the stream alone.
type Replica struct {
	Active bool
	Status string
	Handle string
	Rev    string
	Head   CID
	Data   CID
	// Records and Blocks are the whole repo. They are nil once a #sync
	// moved the repo to a tree the stream did not carry: the consumer still
	// verifies commits inductively from there, but would need getRepo for
	// the content.
	Records map[string]CID
	Blocks  Blocks
}

// Consumer verifies and applies subscribeRepos frames as a Sync 1.1 relay
// does, and also keeps every repo in full from what the frames carry.
type Consumer struct {
	// Key returns an account's signing key, as resolving its DID would.
	Key func(did string) *secec.PublicKey
	// Cursor is the last seq applied.
	Cursor int64
	Repos  map[string]*Replica
	// Resyncs counts #sync events that moved a repo off the known chain.
	Resyncs int
}

// NewConsumer returns a consumer with no state.
func NewConsumer(key func(string) *secec.PublicKey) *Consumer {
	return &Consumer{Key: key, Repos: map[string]*Replica{}}
}

// Clone returns an independent copy, for a consumer that disconnects here.
func (c *Consumer) Clone() *Consumer {
	out := &Consumer{Key: c.Key, Cursor: c.Cursor, Repos: map[string]*Replica{}, Resyncs: c.Resyncs}
	for did, r := range c.Repos {
		n := *r
		n.Records = maps.Clone(r.Records)
		n.Blocks = maps.Clone(r.Blocks)
		out.Repos[did] = &n
	}
	return out
}

// EmptyTree is the root of a tree with no records.
var EmptyTree, _ = BuildTree(nil)

// Event is a decoded message frame.
type Event struct {
	Type string // "#commit", ...
	Seq  int64
	DID  string
	Body map[string]any
}

// StreamError is an error frame (op -1).
type StreamError struct{ Name, Message string }

func (e *StreamError) Error() string { return "stream error " + e.Name + ": " + e.Message }

type field struct {
	kind               string
	nullable, optional bool
}

// eventFields are the message bodies' fields, from the lexicon.
var eventFields = map[string]map[string]field{
	"#commit": {
		"seq": {kind: "int"}, "rebase": {kind: "bool"}, "tooBig": {kind: "bool"}, "repo": {kind: "text"},
		"commit": {kind: "cid"}, "rev": {kind: "text"}, "since": {kind: "text", nullable: true}, "blocks": {kind: "bytes"},
		"ops": {kind: "array"}, "blobs": {kind: "array"}, "prevData": {kind: "cid", optional: true}, "time": {kind: "text"},
	},
	"#sync": {
		"seq": {kind: "int"}, "did": {kind: "text"}, "blocks": {kind: "bytes"}, "rev": {kind: "text"}, "time": {kind: "text"},
	},
	"#identity": {
		"seq": {kind: "int"}, "did": {kind: "text"}, "time": {kind: "text"}, "handle": {kind: "text", optional: true},
	},
	"#account": {
		"seq": {kind: "int"}, "did": {kind: "text"}, "time": {kind: "text"}, "active": {kind: "bool"}, "status": {kind: "text", optional: true},
	},
	"#info": {"name": {kind: "text"}, "message": {kind: "text", optional: true}},
	"repoOp": {
		"action": {kind: "text"}, "path": {kind: "text"}, "cid": {kind: "cid", nullable: true}, "prev": {kind: "cid", optional: true},
	},
}

func checkFields(name string, m map[string]any) error {
	spec := eventFields[name]
	for k := range m {
		if _, ok := spec[k]; !ok {
			return fmt.Errorf("%s has unknown field %q", name, k)
		}
	}
	for k, f := range spec {
		v, present := m[k]
		if !present {
			if f.optional {
				continue
			}
			return fmt.Errorf("%s lacks %q", name, k)
		}
		if v == nil && f.nullable {
			continue
		}
		kind := "other"
		switch v.(type) {
		case int64:
			kind = "int"
		case bool:
			kind = "bool"
		case string:
			kind = "text"
		case []byte:
			kind = "bytes"
		case CID:
			kind = "cid"
		case []any:
			kind = "array"
		}
		if kind != f.kind {
			return fmt.Errorf("%s %q is a %T, want %s", name, k, v, f.kind)
		}
	}
	return nil
}

// ParseFrame decodes one binary websocket message. An error frame is a
// *StreamError.
func ParseFrame(frame []byte) (*Event, error) {
	hv, rest, err := DecodeCBORPrefix(frame)
	if err != nil {
		return nil, fmt.Errorf("frame header: %w", err)
	}
	h, ok := hv.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("frame header is a %T", hv)
	}
	bv, err := DecodeCBOR(rest)
	if err != nil {
		return nil, fmt.Errorf("frame body: %w", err)
	}
	body, ok := bv.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("frame body is a %T", bv)
	}
	if h["op"] == int64(-1) {
		name, _ := body["error"].(string)
		msg, _ := body["message"].(string)
		return nil, &StreamError{name, msg}
	}
	typ, _ := h["t"].(string)
	if h["op"] != int64(1) || len(h) != 2 || eventFields[typ] == nil || typ == "repoOp" {
		return nil, fmt.Errorf("frame header %v", h)
	}
	return ParseBody(typ, body)
}

// ParseBody checks a message body of type typ.
func ParseBody(typ string, body map[string]any) (*Event, error) {
	if err := checkFields(typ, body); err != nil {
		return nil, err
	}
	e := &Event{Type: typ, Body: body}
	e.Seq, _ = body["seq"].(int64)
	e.DID, _ = body["did"].(string)
	if typ == "#commit" {
		e.DID = body["repo"].(string)
	}
	if typ == "#info" {
		return e, nil
	}
	if !strings.HasPrefix(e.DID, "did:") {
		return nil, fmt.Errorf("%s did %q", typ, e.DID)
	}
	if _, err := time.Parse(time.RFC3339, body["time"].(string)); err != nil {
		return nil, fmt.Errorf("%s time: %w", typ, err)
	}
	return e, nil
}

// Apply verifies e against what the consumer knows and applies it.
func (c *Consumer) Apply(e *Event) error {
	if e.Type == "#info" {
		return nil
	}
	if e.Seq <= c.Cursor {
		return fmt.Errorf("seq %d after %d", e.Seq, c.Cursor)
	}
	if err := c.apply(e); err != nil {
		return fmt.Errorf("seq %d %s %s: %w", e.Seq, e.Type, e.DID, err)
	}
	c.Cursor = e.Seq
	return nil
}

func (c *Consumer) apply(e *Event) error {
	r := c.Repos[e.DID]
	if r == nil {
		r = &Replica{}
		c.Repos[e.DID] = r
	}
	switch e.Type {
	case "#identity":
		r.Handle, _ = e.Body["handle"].(string)
	case "#account":
		active := e.Body["active"].(bool)
		status, has := e.Body["status"].(string)
		if active == has {
			return fmt.Errorf("active=%t with status %q", active, status)
		}
		if status == "deleted" {
			delete(c.Repos, e.DID)
			return nil
		}
		r.Active, r.Status = active, status
	case "#sync":
		return c.applySync(r, e)
	case "#commit":
		return c.applyCommit(r, e)
	}
	return nil
}

// commitFromCAR parses a frame's CAR and its signed commit, which must be
// the one root and the first block.
func (c *Consumer) commitFromCAR(e *Event) (CID, *Commit, *CAR, error) {
	car, err := ParseCAR(e.Body["blocks"].([]byte))
	if err != nil {
		return "", nil, nil, err
	}
	if len(car.Roots) != 1 {
		return "", nil, nil, fmt.Errorf("CAR has %d roots", len(car.Roots))
	}
	head := car.Roots[0]
	raw, ok := car.Map()[head]
	if !ok {
		return "", nil, nil, fmt.Errorf("CAR lacks its root %s", head)
	}
	commit, err := ParseCommit(raw, c.Key(e.DID))
	if err != nil {
		return "", nil, nil, err
	}
	if commit.DID != e.DID {
		return "", nil, nil, fmt.Errorf("commit is for %s", commit.DID)
	}
	if commit.Rev != e.Body["rev"] {
		return "", nil, nil, fmt.Errorf("rev %v, commit rev %s", e.Body["rev"], commit.Rev)
	}
	return head, commit, car, nil
}

func (c *Consumer) applySync(r *Replica, e *Event) error {
	if n := len(e.Body["blocks"].([]byte)); n > 10_000 {
		return fmt.Errorf("blocks is %d bytes", n)
	}
	head, commit, car, err := c.commitFromCAR(e)
	if err != nil {
		return err
	}
	if len(car.Blocks) != 1 {
		return fmt.Errorf("CAR has %d blocks", len(car.Blocks))
	}
	if commit.Rev < r.Rev || (commit.Rev == r.Rev && head != r.Head) {
		return fmt.Errorf("rev %s head %s after rev %s head %s", commit.Rev, head, r.Rev, r.Head)
	}
	switch {
	case commit.Data == EmptyTree:
		_, r.Blocks = BuildTree(nil)
		r.Records = map[string]CID{}
	case r.Records != nil && r.Data == commit.Data:
		delete(r.Blocks, r.Head)
	default:
		r.Records, r.Blocks = nil, nil
		c.Resyncs++
	}
	if r.Blocks != nil {
		r.Blocks[head] = car.Blocks[0].Data
	}
	r.Rev, r.Head, r.Data = commit.Rev, head, commit.Data
	return nil
}

// Limits from the lexicon.
const (
	maxCommitOps    = 200
	maxCommitBlocks = 2_000_000
)

func (c *Consumer) applyCommit(r *Replica, e *Event) error {
	b := e.Body
	if b["rebase"] != false || b["tooBig"] != false {
		return fmt.Errorf("rebase=%v tooBig=%v", b["rebase"], b["tooBig"])
	}
	if n := len(b["blocks"].([]byte)); n > maxCommitBlocks {
		return fmt.Errorf("blocks is %d bytes, the limit is %d", n, maxCommitBlocks)
	}
	if !r.Active {
		return fmt.Errorf("commit for an account announced as %q", r.Status)
	}
	head, commit, car, err := c.commitFromCAR(e)
	if err != nil {
		return err
	}
	if b["commit"] != head {
		return fmt.Errorf("commit %v is not the CAR root %s", b["commit"], head)
	}
	// The chain: this commit follows the one the consumer has. An account's
	// first commit says it follows none, and leaves prevData out.
	if prevData, has := b["prevData"]; r.Rev == "" && (b["since"] != nil || has) {
		return fmt.Errorf("first commit with since %v, prevData %v", b["since"], prevData)
	} else if r.Rev == "" {
		r.Data, r.Records = EmptyTree, map[string]CID{}
		_, r.Blocks = BuildTree(nil)
	} else if b["since"] != r.Rev {
		return fmt.Errorf("since %v, last rev %s", b["since"], r.Rev)
	}
	if commit.Rev <= r.Rev {
		return fmt.Errorf("rev %s after %s", commit.Rev, r.Rev)
	}
	if r.Rev != "" && b["prevData"] != r.Data {
		return fmt.Errorf("prevData %v, last data %s", b["prevData"], r.Data)
	}
	ops, err := parseOps(b["ops"].([]any))
	if err != nil {
		return err
	}
	for _, v := range b["blobs"].([]any) {
		if _, ok := v.(CID); !ok {
			return fmt.Errorf("blobs entry is a %T", v)
		}
	}
	blocks := car.Map()

	// The inductive proof: the blocks alone show that undoing ops on the new
	// tree gives the old one.
	prev, err := Invert(blocks, commit.Data, ops)
	if err != nil {
		return err
	}
	if prev != r.Data {
		return fmt.Errorf("undoing the ops gives tree %s, want %s", prev, r.Data)
	}

	// What a block may be there for: the commit, a node or record of the new
	// tree, or the old version of a record the ops removed.
	allowed := map[CID]bool{head: true}
	if _, err := flatten(blocks, commit.Data, true, func(n CID) { allowed[n] = true }); err != nil {
		return err
	}
	for _, op := range ops {
		if op.CID != "" {
			allowed[op.CID] = true
			if _, ok := blocks[op.CID]; !ok {
				return fmt.Errorf("op %s %s: record block %s is not in the CAR", op.Action, op.Path, op.CID)
			}
		} else {
			allowed[op.Prev] = true
		}
	}
	for c := range blocks {
		if !allowed[c] && !r.holds(c) {
			return fmt.Errorf("CAR block %s belongs to neither tree", c)
		}
	}

	if r.Records != nil {
		for _, op := range ops {
			if r.Records[op.Path] != op.Prev {
				return fmt.Errorf("op %s %s: prev %s, last value %s", op.Action, op.Path, op.Prev, r.Records[op.Path])
			}
			if op.CID == "" {
				delete(r.Records, op.Path)
			} else {
				r.Records[op.Path] = op.CID
			}
		}
		if want, _ := BuildTree(r.Records); want != commit.Data {
			return fmt.Errorf("applying the ops gives tree %s, want %s", want, commit.Data)
		}
		// The blocks carried so far must hold the whole new repo. Drop the
		// rest, so a block that comes back later must be sent again.
		maps.Copy(r.Blocks, blocks)
		_, _, reachable, err := LoadRepo(r.Blocks, head, c.Key(e.DID))
		if err != nil {
			return fmt.Errorf("the repo is incomplete after the commit: %w", err)
		}
		for c := range r.Blocks {
			if !reachable[c] {
				delete(r.Blocks, c)
			}
		}
	}
	r.Rev, r.Head, r.Data = commit.Rev, head, commit.Data
	return nil
}

// Resync gives the consumer an account's whole repo at the head it already
// knows, as getRepo would serve it.
func (c *Consumer) Resync(did string, car *CAR) error {
	r := c.Repos[did]
	if r == nil {
		return fmt.Errorf("resync of unknown %s", did)
	}
	if len(car.Roots) != 1 || car.Roots[0] != r.Head {
		return fmt.Errorf("repo CAR has roots %v, the stream says %s", car.Roots, r.Head)
	}
	_, records, err := VerifyRepo(car.Map(), r.Head, c.Key(did))
	if err != nil {
		return err
	}
	r.Records, r.Blocks = records, car.Map()
	return nil
}

// holds reports whether c is a block of the repo as last known. Without the
// content it cannot tell, and says yes.
func (r *Replica) holds(c CID) bool {
	if r.Blocks == nil {
		return true
	}
	_, ok := r.Blocks[c]
	return ok
}

func parseOps(list []any) ([]RepoOp, error) {
	if len(list) > maxCommitOps {
		return nil, fmt.Errorf("%d ops", len(list))
	}
	seen := map[string]bool{}
	var ops []RepoOp
	for _, v := range list {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("op is a %T", v)
		}
		if err := checkFields("repoOp", m); err != nil {
			return nil, err
		}
		op := RepoOp{Action: m["action"].(string), Path: m["path"].(string)}
		op.CID, _ = m["cid"].(CID)
		op.Prev, _ = m["prev"].(CID)
		want := map[string][2]bool{"create": {true, false}, "update": {true, true}, "delete": {false, true}}[op.Action]
		if want == [2]bool{} || [2]bool{op.CID != "", op.Prev != ""} != want || op.CID == op.Prev {
			return nil, fmt.Errorf("op %s %s has cid %s prev %s", op.Action, op.Path, op.CID, op.Prev)
		}
		if seen[op.Path] {
			return nil, fmt.Errorf("two ops for %s", op.Path)
		}
		seen[op.Path] = true
		ops = append(ops, op)
	}
	return ops, nil
}
