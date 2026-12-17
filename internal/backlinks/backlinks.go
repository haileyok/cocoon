// Package backlinks tells which records point at the same thing, so that an
// account keeps one like, repost, follow or block of it.
package backlinks

import (
	"crypto/sha256"
	"encoding/binary"
	"slices"

	"github.com/haileyok/cocoon/internal/lexdata"
)

// Collections are those whose records have a subject there should be only one
// record for, as in the reference PDS's getBacklinks.
var Collections = []string{
	"app.bsky.feed.like",
	"app.bsky.feed.repost",
	"app.bsky.graph.block",
	"app.bsky.graph.follow",
}

// Subject is what the stored record of collection points at: the account
// followed or blocked, or the record liked or reposted. It is "" if the
// record is in another collection or has no readable subject.
func Subject(collection string, record []byte) string {
	if !slices.Contains(Collections, collection) {
		return ""
	}
	value, err := lexdata.DecodeStoredRecord(record)
	if err != nil {
		return ""
	}
	subject := value["subject"]
	if ref, ok := subject.(map[string]any); ok {
		subject = ref["uri"]
	}
	s, _ := subject.(string)
	return s
}

// Key is the value of records.backlink for a record: nil outside Collections,
// 0 if the record has no subject, and otherwise a hash of the account, the
// collection and the subject. An index on it finds an account's records of a
// subject. It costs 8 bytes a record, where the subject itself can be too long
// for a PostgreSQL index.
func Key(did, collection string, record []byte) *int64 {
	if !slices.Contains(Collections, collection) {
		return nil
	}
	var key int64
	if subject := Subject(collection, record); subject != "" {
		sum := sha256.Sum256([]byte(did + "\x00" + collection + "\x00" + subject))
		key = int64(binary.BigEndian.Uint64(sum[:]))
	}
	return &key
}
