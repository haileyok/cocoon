package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
)

// refStore writes one account's store of the reference PDS: a SQLite file, two
// keys, and its blobs. The statements and their order are those of actor-store.
type refStore struct {
	m        *model
	state    string // the server's state directory
	template string // an empty store.sqlite
	db       *database
}

func refActorDir(state, did string) string {
	h := sha256.Sum256([]byte(did))
	return filepath.Join(state, "data", "actors", hex.EncodeToString(h[:1]), did)
}

var (
	refInsertBlock    = insert("repo_block", "cid", "repoRev", "size", "content") + " ON CONFLICT DO NOTHING"
	refInsertRecord   = insert("record", "uri", "cid", "collection", "rkey", "repoRev", "indexedAt") + ` ON CONFLICT (uri) DO UPDATE SET cid=excluded.cid, "repoRev"=excluded."repoRev", "indexedAt"=excluded."indexedAt"`
	refInsertBacklink = insert("backlink", "uri", "path", "linkTo") + " ON CONFLICT DO NOTHING"
	refInsertBlob     = insert("blob", "cid", "mimeType", "size", "createdAt")
	refInsertBlobUse  = insert("record_blob", "blobCid", "recordUri") + " ON CONFLICT DO NOTHING"
	refInsertRoot     = insert("repo_root", "did", "cid", "rev", "indexedAt")
	refInsertPref     = insert("account_pref", "name", "valueJson")
)

const (
	refUpdateRoot     = `UPDATE repo_root SET cid=?, rev=?, "indexedAt"=?`
	refDeleteBlock    = "DELETE FROM repo_block WHERE cid=?"
	refDeleteRecord   = "DELETE FROM record WHERE uri=?"
	refDeleteBacklink = "DELETE FROM backlink WHERE uri=?"
	refDeleteBlobUse  = `DELETE FROM record_blob WHERE "recordUri"=?`
)

func (s *refStore) created(a *account, c *commit) error {
	dir := refActorDir(s.state, a.did)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "key"), s.m.signingKey(a).Bytes(), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "kem_key"), s.m.kemKey(a).Bytes(), 0o644); err != nil {
		return err
	}
	path := filepath.Join(dir, "store.sqlite")
	if err := copyFile(path, s.template); err != nil {
		return err
	}
	var err error
	if s.db, err = openDatabase(path, 256<<10); err != nil {
		return err
	}
	if err := s.db.exec(refInsertRoot, a.did, c.cid.String(), c.rev, iso(c.t)); err != nil {
		return err
	}
	if err := s.blocks(c); err != nil {
		return err
	}
	if a.prefs {
		for _, p := range s.m.preferences(a) {
			if err := s.db.exec(refInsertPref, p.name, p.value); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *refStore) blocks(c *commit) error {
	// Its order: tree nodes, records, the commit.
	put := func(cid string, b []byte) error { return s.db.exec(refInsertBlock, cid, c.rev, int64(len(b)), b) }
	nodes := c.blocks[:len(c.blocks)-1]
	for _, b := range nodes {
		if err := put(b.CID.String(), b.Data); err != nil {
			return err
		}
	}
	for _, ch := range c.changes {
		if !ch.del {
			if err := put(ch.rec.cid.String(), ch.rec.value); err != nil {
				return err
			}
		}
	}
	head := c.blocks[len(c.blocks)-1]
	if err := put(head.CID.String(), head.Data); err != nil {
		return err
	}
	for _, old := range c.removed {
		if err := s.db.exec(refDeleteBlock, old.String()); err != nil {
			return err
		}
	}
	return nil
}

func (s *refStore) commit(a *account, c *commit) error {
	at := iso(c.t)
	for _, b := range c.uploads {
		if err := s.db.exec(refInsertBlob, b.cid.String(), "image/jpeg", int64(b.size), at); err != nil {
			return err
		}
		dir := filepath.Join(s.state, "blobs", a.did)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, b.cid.String()), s.m.blobData(a, b.n), 0o644); err != nil {
			return err
		}
		paid(nil, b.size)
	}
	if err := s.blocks(c); err != nil {
		return err
	}
	for _, ch := range c.changes {
		uri := uriOf(a, ch.rec)
		if ch.del || ch.update {
			if err := s.db.exec(refDeleteBacklink, uri); err != nil {
				return err
			}
			if err := s.db.exec(refDeleteBlobUse, uri); err != nil {
				return err
			}
		}
		if ch.del {
			if err := s.db.exec(refDeleteRecord, uri); err != nil {
				return err
			}
			continue
		}
		if err := s.db.exec(refInsertRecord, uri, ch.rec.cid.String(), ch.rec.collection, ch.rec.rkey, c.rev, at); err != nil {
			return err
		}
		if ch.rec.subject != "" {
			path := "subject"
			if ch.rec.kind == kindLike || ch.rec.kind == kindRepost {
				path = "subject.uri"
			}
			if err := s.db.exec(refInsertBacklink, uri, path, ch.rec.subject); err != nil {
				return err
			}
		}
		for _, b := range ch.rec.blobs {
			if err := s.db.exec(refInsertBlobUse, b.cid.String(), uri); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *refStore) finish(o *outcome, t int64) error {
	if err := s.db.exec(refUpdateRoot, o.root.String(), o.rev, iso(t)); err != nil {
		return err
	}
	return s.db.close()
}

// tee sends an account's history to the reference's store and to the spill.
type tee struct {
	ref   *refStore
	spill *spill
	last  int64
	buf   []byte
}

func (t *tee) created(a *account, c *commit) error {
	t.last = c.t
	if err := t.ref.created(a, c); err != nil {
		return fmt.Errorf("the reference's store: %w", err)
	}
	t.buf = encodeCommit(t.buf[:0], a, c, true)
	return t.spill.add(c.t, t.buf)
}

func (t *tee) commit(a *account, c *commit) error {
	t.last = c.t
	if err := t.ref.commit(a, c); err != nil {
		return fmt.Errorf("the reference's store: %w", err)
	}
	t.buf = encodeCommit(t.buf[:0], a, c, false)
	return t.spill.add(c.t, t.buf)
}
