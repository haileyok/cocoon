package lexicon

import (
	"strings"
)

// Record is a record type.
type Record struct {
	NSID string

	key string // the definition's "key"
	// What a record key has to satisfy, and what the error is if it does not.
	checkKey func(string) bool
	keyError string
	record   *schema
}

// RecordFor returns the record type nsid names, or nil if there is no lexicon
// for one here.
func RecordFor(nsid string) *Record {
	if r, ok := reg.records.Load(nsid); ok {
		return r.(*Record)
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	main := reg.def(nsid, "main")
	if main == nil {
		return nil
	}
	var r *Record
	if text(main, "type") == "record" {
		r = &Record{NSID: nsid, record: reg.ref(nsid, nsid)}
		r.setKey(text(main, "key"))
	}
	reg.records.Store(nsid, r)
	return r
}

// setKey takes a record definition's "key". The reference words these errors in
// its own way (lex-schema/src/schema/record-key.ts).
func (r *Record) setKey(kind string) {
	r.key = kind
	if literal, ok := strings.CutPrefix(kind, "literal:"); ok {
		r.checkKey = func(key string) bool { return key == literal }
		r.keyError = "Expected " + previewString(literal)
		return
	}
	name := kind
	switch kind {
	case "any":
		kind, name = "record-key", "record-key"
	case "tid", "nsid":
		name = strings.ToUpper(kind)
	default:
		panic("lexicon: unknown kind of record key " + kind)
	}
	r.checkKey = formats[kind].check
	r.keyError = "Invalid " + name + " string format"
}

// CheckKey checks a record key against the kind the type asks for. The error's
// text is the reference's.
func (r *Record) CheckKey(rkey string) error {
	if r.checkKey(rkey) {
		return nil
	}
	is := &issue{message: r.keyError}
	if strings.HasPrefix(r.keyError, "Expected") {
		is.message += " (got " + previewString(rkey) + ")"
	}
	return is
}

// Check checks a record, given as a raw JSON object (see jsonscan.Parse), and
// returns the first thing wrong with it. The record must have a $type.
//
// The error's text is the reference's, such as "Missing required key "text" at
// $.record". path says where the record is in the request, for that text: it is
// ".record" for createRecord and putRecord and ".writes[2].value" for
// applyWrites, as far as the reference says so.
func (r *Record) Check(record []byte, path string) error {
	if is := r.record.check(&checker{validate: true}, record, 0); is != nil {
		return is.in(path)
	}
	return nil
}
