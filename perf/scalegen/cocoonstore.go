package main

import (
	"database/sql/driver"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/jcalabro/atmos"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/atmos/api/lextypes"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/gt"
)

// cocoonStore writes cocoon's database from the spill, and both servers' event
// logs, whose rows are in the same order.
type cocoonStore struct {
	m        *model
	db       *database
	seq      *database // the reference's sequencer.sqlite
	outcomes []*outcome
	progress
}

var (
	insertActor     = insert("actors", "did", "handle")
	insertRepo      = insert("repos", "did", "created_at", "email", "email_confirmed_at", "password", "session_version", "signing_key", "kem_key", "rev", "root", "since_floor", "preferences", "deactivated", "invites_disabled", "two_factor_type", "two_factor_failed_attempts", "agent")
	insertBlobIndex = insert("public_blob_indices", "did", "nsid", "rkey", "complete", "rev")
	insertBlock     = insert("blocks", "did", "cid", "rev", "value") + " ON CONFLICT (did,cid) DO UPDATE SET rev=excluded.rev, value=excluded.value"
	insertRecord    = insert("records", "did", "created_at", "nsid", "rkey", "cid", "backlink", "value") + " ON CONFLICT (did,nsid,rkey) DO UPDATE SET created_at=excluded.created_at, cid=excluded.cid, backlink=excluded.backlink, value=excluded.value"
	insertBlob      = insert("blobs", "id", "created_at", "did", "cid", "ref_count", "storage", "mime_type", "size", "untethered")
	insertBlobPart  = insert("blob_parts", "blob_id", "idx", "data")
	insertBlobRef   = insert("public_blob_refs", "did", "nsid", "rkey", "blob_cid", "rev")
	insertEvent     = insert("event_records", "seq", "created_at", "did", "type", "data")
	insertSession   = insert("sessions", "id", "did", "session_version", "scope", "legacy", "created_at", "expires_at")
	insertRefresh   = insert("session_refresh_tokens", "id", "session_id", "did", "created_at", "expires_at")
	insertRefEvent  = insert("repo_seq", "did", "eventType", "event", "invalidated", "sequencedAt")
)

const (
	deleteBlock    = "DELETE FROM blocks WHERE did=? AND cid=?"
	deleteRecord   = "DELETE FROM records WHERE did=? AND nsid=? AND rkey=?"
	deleteBlobRefs = "DELETE FROM public_blob_refs WHERE did=? AND nsid=? AND rkey=?"
	blobPartSize   = 0x10000
)

// write adds what is in the spill and not in the databases yet. On SIGTERM it
// saves how far it came and returns errStopped.
func (s *cocoonStore) write(sp *spill) error {
	type batch struct {
		commits []*spilled
		err     error
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, os.Interrupt)
	defer signal.Stop(stop)
	// Read one part ahead: decoding and sorting take about as long as writing. The
	// last parts take several GB each.
	batches, slot := make([]chan batch, len(sp.sizes)), make(chan struct{}, 1)
	for i := range batches {
		batches[i] = make(chan batch, 1)
	}
	go func() {
		for i := s.Part; i < len(batches); i++ {
			slot <- struct{}{}
			c, err := sp.read(i)
			batches[i] <- batch{c, err}
		}
	}()
	var total, before int64
	for i, n := range sp.sizes {
		total += n
		if i < s.Part {
			before += n
		}
	}
	began, said, first, done := time.Now(), time.Now(), s.Commits, before
	for ; s.Part < len(batches); s.Part++ {
		b := <-batches[s.Part]
		<-slot
		if b.err != nil {
			return b.err
		}
		for ; s.Commit < len(b.commits); s.Commit++ {
			select {
			case <-stop:
				if err := errors.Join(s.db.close(), s.seq.close()); err != nil {
					return err
				}
				return errors.Join(s.save(sp.dir), errStopped)
			default:
			}
			if err := s.add(b.commits[s.Commit]); err != nil {
				return err
			}
			b.commits[s.Commit] = nil
			s.Commits++
			if time.Since(said) > time.Minute {
				said = time.Now()
				at := done + sp.sizes[s.Part]*int64(s.Commit)/int64(len(b.commits))
				left := time.Duration(float64(time.Since(began)) / float64(max(at-before, 1)) * float64(total-at))
				log.Printf("cocoon.db: part %d of %d, %d commits, %.0f/s, %.1f of %.1f GB, %s left at this rate", s.Part+1, len(batches), s.Commits,
					float64(s.Commits-first)/time.Since(began).Seconds(), float64(at)/1e9, float64(total)/1e9, left.Round(time.Minute))
			}
		}
		done += sp.sizes[s.Part]
		s.Commit = 0
	}
	return nil
}

func (s *cocoonStore) add(c *spilled) error {
	a := &s.m.accts[c.acct]
	exec := s.db.exec
	if c.genesis {
		o := s.outcomes[a.idx]
		var prefs driver.Value
		if a.prefs {
			prefs = encodePreferences(s.m.preferences(a))
		}
		created := sqliteTime(c.t)
		if err := exec(insertActor, a.did, a.handle); err != nil {
			return err
		}
		if err := exec(insertRepo, a.did, created, a.email(), created, s.Password, a.sessionVersion(), s.m.signingKey(a).Bytes(), s.m.kemKey(a).Bytes(), o.rev, cidBytes(o.root), "", prefs, int64(0), int64(0), "none", int64(0), int64(0)); err != nil {
			return err
		}
		if err := exec(insertBlobIndex, a.did, "", "", int64(1), o.rev); err != nil {
			return err
		}
	}
	for _, b := range c.uploads {
		s.Blobs++
		if err := exec(insertBlob, s.Blobs, atmos.NewTID(c.t-1000, 0).String(), a.did, cidBytes(b.cid), int64(1), "sqlite", "image/jpeg", int64(b.size), int64(0)); err != nil {
			return err
		}
		data := s.m.blobData(a, b.n)
		for i := int64(0); len(data) > 0; i++ {
			n := min(len(data), blobPartSize)
			if err := exec(insertBlobPart, s.Blobs, i, data[:n]); err != nil {
				return err
			}
			data = data[n:]
		}
	}
	for _, ch := range c.changes {
		if !ch.del {
			if err := exec(insertBlock, a.did, cidBytes(ch.rec.cid), c.rev, ch.rec.value); err != nil {
				return err
			}
		}
	}
	for _, b := range c.blocks {
		if err := exec(insertBlock, a.did, cidBytes(b.CID), c.rev, b.Data); err != nil {
			return err
		}
	}
	created := atmos.NewTID(c.t-20, 0).String()
	for i, ch := range c.changes {
		if ch.update && ch.rec.kind == kindProfile {
			if err := exec(deleteBlobRefs, a.did, ch.rec.collection, ch.rec.rkey); err != nil {
				return err
			}
		}
		if ch.del {
			if err := exec(deleteRecord, a.did, ch.rec.collection, ch.rec.rkey); err != nil {
				return err
			}
			continue
		}
		for _, b := range ch.rec.blobs {
			if err := exec(insertBlobRef, a.did, ch.rec.collection, ch.rec.rkey, b.cid.String(), c.rev); err != nil {
				return err
			}
		}
		var link driver.Value
		if c.links[i] != nil {
			link = *c.links[i]
		}
		if err := exec(insertRecord, a.did, created, ch.rec.collection, ch.rec.rkey, ch.rec.cid.String(), link, ch.rec.value); err != nil {
			return err
		}
	}
	for _, old := range c.removed {
		if err := exec(deleteBlock, a.did, cidBytes(old)); err != nil {
			return err
		}
	}
	if len(c.car) > 0 {
		return s.announce(a, c)
	}
	return nil
}

// announce writes the events of a commit, or of a new account.
func (s *cocoonStore) announce(a *account, c *spilled) error {
	now := iso(c.t)
	link := func(c cbor.CID) lextypes.LexCIDLink { return lextypes.LexCIDLink{Link: c.String()} }
	commit := &comatproto.SyncSubscribeRepos_Commit{Repo: a.did, Commit: link(c.cid), Rev: c.rev, Blocks: c.car, Time: now}
	if !c.genesis {
		commit.Since, commit.PrevData = gt.Some(c.since), gt.Some(link(c.prevData))
	}
	for _, ch := range c.changes {
		op := comatproto.SyncSubscribeRepos_RepoOp{Action: "create", Path: ch.rec.collection + "/" + ch.rec.rkey}
		if ch.update {
			op.Action = "update"
		}
		if ch.del {
			op.Action = "delete"
		} else {
			op.CID = gt.Some(link(ch.rec.cid))
		}
		if ch.prev.Defined() {
			op.Prev = gt.Some(link(ch.prev))
		}
		commit.Ops = append(commit.Ops, op)
	}
	if !c.genesis {
		return s.event(a, c.t, &firehose.Event{RepoCommit: commit}, "append", refCommitEvent(a, c))
	}
	head, err := headCAR(c)
	if err != nil {
		return err
	}
	identity := cbor.AppendMapHeader(nil, 2)
	identity = cbor.AppendText(cbor.AppendTextKey(identity, "did"), a.did)
	identity = cbor.AppendText(cbor.AppendTextKey(identity, "handle"), a.handle)
	active := cbor.AppendMapHeader(nil, 2)
	active = cbor.AppendText(cbor.AppendTextKey(active, "did"), a.did)
	active = cbor.AppendBool(cbor.AppendTextKey(active, "active"), true)
	sync := cbor.AppendMapHeader(nil, 3)
	sync = cbor.AppendText(cbor.AppendTextKey(sync, "did"), a.did)
	sync = cbor.AppendText(cbor.AppendTextKey(sync, "rev"), c.rev)
	sync = cbor.AppendBytes(cbor.AppendTextKey(sync, "blocks"), head)
	for _, e := range []struct {
		event *firehose.Event
		typ   string
		ref   []byte
	}{
		{&firehose.Event{RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{DID: a.did, Handle: gt.Some(a.handle), Time: now}}, "identity", identity},
		{&firehose.Event{RepoAccount: &comatproto.SyncSubscribeRepos_Account{DID: a.did, Active: true, Time: now}}, "account", active},
		{&firehose.Event{RepoCommit: commit}, "append", refCommitEvent(a, c)},
		{&firehose.Event{RepoSync: &comatproto.SyncSubscribeRepos_Sync{DID: a.did, Rev: c.rev, Blocks: head, Time: now}}, "sync", sync},
	} {
		if err := s.event(a, c.t, e.event, e.typ, e.ref); err != nil {
			return err
		}
	}
	return nil
}

func (s *cocoonStore) event(a *account, t int64, e *firehose.Event, refType string, ref []byte) error {
	e.SetSeq(s.Next)
	typ, did, data, err := e.MarshalStored()
	if err != nil {
		return fmt.Errorf("an event of %s: %w", a.did, err)
	}
	if err := s.db.exec(insertEvent, s.Next, sqliteTime(t), did, typ, data); err != nil {
		return err
	}
	s.Next++
	s.Events++
	return s.seq.exec(insertRefEvent, a.did, refType, ref, int64(0), iso(t))
}

// refCommitEvent is formatSeqCommit's event.
func refCommitEvent(a *account, c *spilled) []byte {
	n := uint64(10)
	if c.genesis {
		n--
	}
	b := cbor.AppendMapHeader(make([]byte, 0, len(c.car)+600), n)
	b = cbor.AppendTextKey(b, "ops")
	b = cbor.AppendArrayHeader(b, uint64(len(c.changes)))
	for _, ch := range c.changes {
		n := uint64(3)
		if ch.prev.Defined() {
			n++
		}
		b = cbor.AppendMapHeader(b, n)
		b = cbor.AppendTextKey(b, "cid")
		if ch.del {
			b = cbor.AppendNull(b)
		} else {
			b = cbor.AppendCIDLink(b, &ch.rec.cid)
		}
		b = cbor.AppendTextKey(b, "path")
		b = cbor.AppendText(b, ch.rec.collection+"/"+ch.rec.rkey)
		if ch.prev.Defined() {
			b = cbor.AppendTextKey(b, "prev")
			b = cbor.AppendCIDLink(b, &ch.prev)
		}
		b = cbor.AppendTextKey(b, "action")
		action := "create"
		if ch.del {
			action = "delete"
		} else if ch.update {
			action = "update"
		}
		b = cbor.AppendText(b, action)
	}
	b = cbor.AppendText(cbor.AppendTextKey(b, "rev"), c.rev)
	b = cbor.AppendText(cbor.AppendTextKey(b, "repo"), a.did)
	b = cbor.AppendArrayHeader(cbor.AppendTextKey(b, "blobs"), 0)
	b = cbor.AppendTextKey(b, "since")
	if c.genesis {
		b = cbor.AppendNull(b)
	} else {
		b = cbor.AppendText(b, c.since)
	}
	b = cbor.AppendBytes(cbor.AppendTextKey(b, "blocks"), c.car)
	b = cbor.AppendCIDLink(cbor.AppendTextKey(b, "commit"), &c.cid)
	b = cbor.AppendBool(cbor.AppendTextKey(b, "rebase"), false)
	b = cbor.AppendBool(cbor.AppendTextKey(b, "tooBig"), false)
	if !c.genesis {
		b = cbor.AppendCIDLink(cbor.AppendTextKey(b, "prevData"), &c.prevData)
	}
	return b
}
