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
// 0 if the record has no subject, and otherwise a hash of the account in the
// high half and one of the account, collection and subject in the low half. An
// index on it finds an account's records of a subject. It costs 8 bytes a
// record, where the subject itself can be too long for a PostgreSQL index.
//
// The high half keeps an account's keys together. With a hash of everything in
// all 64 bits, each like went to a page of its own in the index, which had to
// be read from disk first and written back later.
//
// 32 bits are few enough to collide, by chance or because someone looked for a
// DID that does. So a key says which records to look at, not that they match.
func Key(did, collection string, record []byte) *int64 {
	if !slices.Contains(Collections, collection) {
		return nil
	}
	var key int64
	if subject := Subject(collection, record); subject != "" {
		key = KeyOf(did, collection, subject)
	}
	return &key
}

// KeyOf is Key for a record with that subject.
func KeyOf(did, collection, subject string) int64 {
	account := sha256.Sum256([]byte(did))
	link := sha256.Sum256([]byte(did + "\x00" + collection + "\x00" + subject))
	return join(binary.BigEndian.Uint32(account[:]), binary.BigEndian.Uint32(link[:]))
}

// join makes a key of its two halves. It is never 0.
func join(account, link uint32) int64 {
	if account|link == 0 {
		return 1
	}
	return int64(uint64(account)<<32 | uint64(link))
}
