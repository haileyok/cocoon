// Package inspect reports, without writing anything, which data in a cocoon
// database the jcalabro/atmos libraries would treat differently from indigo.
//
// It exists for the indigo to atmos migration and lives in the separate
// compat module so the cocoon binary does not link indigo. Every query is a SELECT, run inside
// one read-only transaction on a connection opened read-only (see Open).
package inspect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"sort"
	"strings"

	comatproto "github.com/bluesky-social/indigo/api/atproto"
	"github.com/bluesky-social/indigo/atproto/atdata"
	ipldcbor "github.com/ipfs/go-ipld-cbor"
	acomatproto "github.com/jcalabro/atmos/api/comatproto"
	acar "github.com/jcalabro/atmos/car"
	acbor "github.com/jcalabro/atmos/cbor"

	"github.com/haileyok/cocoon/compat/atmoscompat/legacyrecord"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/recentblocks"
)

// Dialect names the SQL database flavour, matching cocoon's --db-type.
type Dialect string

const (
	SQLite   Dialect = "sqlite"
	Postgres Dialect = "postgres"
)

// MaxSamples caps how many example rows are kept per category.
const MaxSamples = 20

// Category counts rows of one kind that atmos would handle differently.
type Category struct {
	Scanned int            `json:"scanned"`
	Flagged int            `json:"flagged"`
	Reasons map[string]int `json:"reasons,omitempty"`
	Samples []string       `json:"samples,omitempty"`
}

func (c *Category) flag(reason, sample string) {
	c.Flagged++
	if reason != "" {
		if c.Reasons == nil {
			c.Reasons = map[string]int{}
		}
		c.Reasons[normalizeReason(reason)]++
	}
	if len(c.Samples) < MaxSamples {
		if reason != "" {
			sample += ": " + reason
		}
		c.Samples = append(c.Samples, sample)
	}
}

// Report is the result of one inspection. Category keys are stable and are
// listed in Keys.
type Report struct {
	Dialect       Dialect              `json:"dialect"`
	MissingTables []string             `json:"missingTables,omitempty"`
	Categories    map[string]*Category `json:"categories"`
}

// Category keys. Each names what a flagged row means.
const (
	// A CID column atmos's ParseCIDBytes or ParseCIDString rejects.
	KeyCIDUnparseable = "cid-columns/atmos-unparseable"
	// Blocks whose CAR section (CID bytes plus data) exceeds atmos
	// car.MaxBlockSize, so atmos's CAR reader refuses them.
	KeyBlockOverMaxSize = "blocks/over-atmos-car-max-block-size"
	// Blocks whose bytes do not hash to their sha256 CID.
	KeyBlockHashMismatch = "blocks/cid-hash-mismatch"
	// dag-cbor blocks atmos's strict decoder rejects.
	KeyBlockStrictReject = "blocks/dag-cbor-atmos-strict-reject"
	// Stored record values cocoon itself cannot read today (its reader for
	// the table returns an error, so the record is not served).
	KeyRecordCocoonUnreadable = "records/cocoon-cannot-read"
	// Stored record values atmos's strict decoder rejects. Reasons say
	// whether and how cocoon reads them today.
	KeyRecordStrictReject = "records/atmos-strict-reject"
	// Records cocoon reads only through its go-ipld-cbor fallback (indigo
	// atdata rejects them). Reasons say whether atmos decodes and renders them.
	KeyRecordNeedsFallback = "records/cocoon-reads-via-fallback-only"
	// Records cocoon reads today that the Step 3 reader for the table refuses
	// (lexdata.DecodeStoredRecord for repo records, lexdata.DecodeCBOR for
	// space records): such a record would stop being served.
	KeyRecordStep3Refuses = "records/step3-reader-refuses"
	// Records holding a legacy blob object {cid, mimeType}.
	KeyRecordLegacyBlob = "records/legacy-blob"
	// Records cocoon serves whose JSON would differ, or fail, if rendered by
	// atmos (cbor.Unmarshal then cbor.ToJSON) instead of cocoon's reader.
	KeyRecordJSONDiffers = "records/json-render-differs"
	// Commit events whose blobs list is non-empty.
	KeyEventNonEmptyBlobs = "events/commit-non-empty-blobs"
	// Commit events whose blocks field is absent or empty.
	KeyEventEmptyBlocks = "events/commit-empty-blocks"
	// Events atmos cannot decode, or re-encodes to different bytes for a
	// reason other than the known empty-blocks difference.
	KeyEventRoundTrip = "events/atmos-roundtrip-differs"
)

// Keys lists every category key in report order.
var Keys = []string{
	KeyCIDUnparseable,
	KeyBlockOverMaxSize,
	KeyBlockHashMismatch,
	KeyBlockStrictReject,
	KeyRecordCocoonUnreadable,
	KeyRecordStrictReject,
	KeyRecordNeedsFallback,
	KeyRecordStep3Refuses,
	KeyRecordLegacyBlob,
	KeyRecordJSONDiffers,
	KeyEventNonEmptyBlobs,
	KeyEventEmptyBlocks,
	KeyEventRoundTrip,
	KeyHeadCommitDiffers,
	KeyHeadCommitStructure,
	KeyHeadMSTAtmosLoad,
	KeyHeadMSTDiffers,
	KeyHeadRecordsDiffer,
	KeyHeadRepairUntrimmedRoot,
	KeyHeadRepairNonMaximalPrefix,
	KeyHeadRepairInvalidKeys,
	KeyHeadRepairImpossible,
	KeyHeadNonNSIDCollections,
}

// Run inspects the database. It opens one read-only transaction and only
// issues SELECT statements.
func Run(ctx context.Context, db *sql.DB, dialect Dialect) (*Report, error) {
	if dialect != SQLite && dialect != Postgres {
		return nil, fmt.Errorf("unknown dialect %q", dialect)
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin read-only transaction: %w", err)
	}
	// Nothing is written, so rolling back is always correct.
	defer func() { _ = tx.Rollback() }()

	r := &Report{Dialect: dialect, Categories: map[string]*Category{}}
	for _, k := range Keys {
		r.Categories[k] = &Category{}
	}
	in := &inspector{ctx: ctx, tx: tx, dialect: dialect, r: r}
	steps := []func() error{
		in.blocks,
		in.byteCIDColumn("repos", "did", "root"),
		in.byteCIDColumn("blobs", "did", "cid"),
		in.stringCIDColumn("records", "did || '/' || nsid || '/' || rkey", "cid"),
		in.stringCIDColumn("public_blob_refs", "did || '/' || nsid || '/' || rkey", "blob_cid"),
		in.stringCIDColumn("space_records", "uri", "cid"),
		in.stringCIDColumn("space_record_blobs", "record_uri", "blob_cid"),
		in.stringCIDColumn("space_record_oplogs", "did || ' ' || space || ' ' || rev", "cid"),
		in.stringCIDColumn("space_record_oplogs", "did || ' ' || space || ' ' || rev", "prev"),
		// Repo records are read with cocoon's lenient reader; space records
		// only ever with indigo atdata (server/handle_space_records.go).
		in.recordValues("records", "did || '/' || nsid || '/' || rkey", legacyrecord.Unmarshal, lexdata.DecodeStoredRecord),
		in.recordValues("space_records", "uri", atdata.UnmarshalCBOR, lexdata.DecodeCBOR),
		in.events,
		in.repoHeads,
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return nil, err
		}
	}
	sort.Strings(r.MissingTables)
	return r, nil
}

type inspector struct {
	ctx     context.Context
	tx      *sql.Tx
	dialect Dialect
	r       *Report
	missing map[string]bool
}

func (in *inspector) cat(k string) *Category { return in.r.Categories[k] }

// tableExists reports whether table exists, recording it as missing if not.
// Table names are compile-time constants, never user input.
// tableExists also notes a table that is missing.
func (in *inspector) tableExists(table string) (bool, error) {
	ok, err := in.hasTable(table)
	if err == nil && !ok && !in.missing[table] {
		if in.missing == nil {
			in.missing = map[string]bool{}
		}
		in.missing[table] = true
		in.r.MissingTables = append(in.r.MissingTables, table)
	}
	return ok, err
}

func (in *inspector) hasTable(table string) (bool, error) {
	var q string
	switch in.dialect {
	case SQLite:
		q = "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '" + table + "'"
	case Postgres:
		// to_regclass sees tables regardless of privileges, so a table the
		// role cannot read fails at SELECT instead of looking absent.
		q = "SELECT COUNT(*) FROM (SELECT to_regclass(quote_ident(current_schema()) || '." + table + "') AS t) r WHERE r.t IS NOT NULL"
	}
	var n int
	if err := in.tx.QueryRowContext(in.ctx, q).Scan(&n); err != nil {
		return false, fmt.Errorf("checking for table %s: %w", table, err)
	}
	return n > 0, nil
}

// scan runs q over table, if it exists, calling fn per row.
func (in *inspector) scan(table, q string, fn func(*sql.Rows) error) error {
	ok, err := in.tableExists(table)
	if err != nil || !ok {
		return err
	}
	rows, err := in.tx.QueryContext(in.ctx, q)
	if err != nil {
		return fmt.Errorf("querying %s: %w", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		if err := fn(rows); err != nil {
			return fmt.Errorf("scanning %s: %w", table, err)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("reading %s: %w", table, err)
	}
	return nil
}

func (in *inspector) blocks() error {
	cids := in.cat(KeyCIDUnparseable)
	size := in.cat(KeyBlockOverMaxSize)
	hash := in.cat(KeyBlockHashMismatch)
	strict := in.cat(KeyBlockStrictReject)
	check := func(id string, cidb, value []byte) {
		id += " " + hex.EncodeToString(cidb)
		cids.Scanned++
		size.Scanned++
		// atmos's CAR reader limits the whole section: CID plus data.
		if section := len(cidb) + len(value); uint64(section) > acar.MaxBlockSize {
			size.flag(fmt.Sprintf("%d-byte section", section), id)
		}
		c, err := acbor.ParseCIDBytes(cidb)
		if err != nil {
			cids.flag(err.Error(), id)
			return
		}
		hash.Scanned++
		if c.Hash() != sha256.Sum256(value) {
			hash.flag("", id)
		}
		if c.Codec() == acbor.CodecDagCBOR {
			strict.Scanned++
			if _, err := acbor.Unmarshal(value); err != nil {
				strict.flag(err.Error(), id)
			}
		}
	}
	if err := in.scan("blocks", "SELECT did, cid, value FROM blocks", func(rows *sql.Rows) error {
		var did sql.NullString
		var cidb, value []byte
		if err := rows.Scan(&did, &cidb, &value); err != nil {
			return err
		}
		check("blocks "+did.String, cidb, value)
		return nil
	}); err != nil {
		return err
	}
	// Databases of older versions don't have it.
	if ok, err := in.hasTable("recent_blocks"); err != nil || !ok {
		return err
	}
	return in.scan("recent_blocks", "SELECT did, root, data FROM recent_blocks", func(rows *sql.Rows) error {
		var did string
		var root, data []byte
		if err := rows.Scan(&did, &root, &data); err != nil {
			return err
		}
		entries, err := recentblocks.Decode(root, data)
		if err != nil {
			hash.flag(err.Error(), "recent_blocks "+did)
			return nil
		}
		for _, e := range entries {
			check("recent_blocks "+did, e.CID.Bytes(), e.Data)
		}
		return nil
	})
}

func (in *inspector) byteCIDColumn(table, idExpr, col string) func() error {
	return func() error {
		cids := in.cat(KeyCIDUnparseable)
		q := "SELECT " + idExpr + ", " + col + " FROM " + table
		return in.scan(table, q, func(rows *sql.Rows) error {
			var id sql.NullString
			var b []byte
			if err := rows.Scan(&id, &b); err != nil {
				return err
			}
			// An unset root (account with no commit yet) is not a CID.
			if len(b) == 0 {
				return nil
			}
			cids.Scanned++
			if _, err := acbor.ParseCIDBytes(b); err != nil {
				cids.flag(err.Error(), table+"."+col+" "+id.String+" "+hex.EncodeToString(b))
			}
			return nil
		})
	}
}

func (in *inspector) stringCIDColumn(table, idExpr, col string) func() error {
	return func() error {
		cids := in.cat(KeyCIDUnparseable)
		q := "SELECT " + idExpr + ", " + col + " FROM " + table
		return in.scan(table, q, func(rows *sql.Rows) error {
			var id sql.NullString
			var s sql.NullString
			if err := rows.Scan(&id, &s); err != nil {
				return err
			}
			if !s.Valid || s.String == "" {
				return nil
			}
			cids.Scanned++
			if _, err := acbor.ParseCIDString(s.String); err != nil {
				cids.flag(err.Error(), table+"."+col+" "+id.String+" "+s.String)
			}
			return nil
		})
	}
}

// recordReader is how cocoon decodes a table's stored record values.
type recordReader func([]byte) (map[string]any, error)

func (in *inspector) recordValues(table, idExpr string, cocoonRead, step3Read recordReader) func() error {
	return func() error { return in.recordValuesNow(table, idExpr, cocoonRead, step3Read) }
}

func (in *inspector) recordValuesNow(table, idExpr string, cocoonRead, step3Read recordReader) error {
	step3 := in.cat(KeyRecordStep3Refuses)
	unreadable := in.cat(KeyRecordCocoonUnreadable)
	strict := in.cat(KeyRecordStrictReject)
	fallback := in.cat(KeyRecordNeedsFallback)
	legacy := in.cat(KeyRecordLegacyBlob)
	jsonDiff := in.cat(KeyRecordJSONDiffers)
	q := "SELECT " + idExpr + ", value FROM " + table
	return in.scan(table, q, func(rows *sql.Rows) error {
		var rid sql.NullString
		var value []byte
		if err := rows.Scan(&rid, &value); err != nil {
			return err
		}
		id := table + " " + rid.String
		unreadable.Scanned++
		strict.Scanned++
		fallback.Scanned++
		legacy.Scanned++
		step3.Scanned++

		cv, cerr := cocoonRead(value)
		if cerr == nil {
			if _, err := step3Read(value); err != nil {
				step3.flag(err.Error(), id)
			}
		}
		_, ierr := atdata.UnmarshalCBOR(value)
		av, aerr := acbor.Unmarshal(value)

		how := "cocoon reads it with indigo atdata"
		switch {
		case cerr != nil:
			how = "cocoon cannot read it either"
			unreadable.flag(cerr.Error(), id)
		case ierr != nil:
			how = "cocoon reads it only via the go-ipld-cbor fallback"
			fallback.flag(atmosVerdict(av, aerr), id)
		}
		if aerr != nil {
			strict.flag(aerr.Error()+"; "+how, id)
		}
		if hasLegacyBlob(genericValue(value, av, aerr)) {
			legacy.flag("", id)
		}
		if cerr == nil {
			jsonDiff.Scanned++
			if d := diffJSON(cv, av, aerr); d != "" {
				jsonDiff.flag(d, id)
			}
		}
		return nil
	})
}

// atmosVerdict says whether atmos could serve a record cocoon reads only
// through its fallback.
func atmosVerdict(av any, aerr error) string {
	if aerr != nil {
		return "atmos cannot decode it"
	}
	if _, err := acbor.ToJSON(av); err != nil {
		return "atmos decodes but cannot render it: " + err.Error()
	}
	return "atmos decodes and renders it"
}

// genericValue decodes value into plain maps and slices for shape checks,
// as permissively as possible.
func genericValue(value []byte, av any, aerr error) any {
	var m map[string]any
	if err := ipldcbor.DecodeInto(value, &m); err == nil {
		return m
	}
	if aerr == nil {
		return av
	}
	return nil
}

func hasLegacyBlob(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		if len(x) == 2 {
			_, c := x["cid"].(string)
			_, m := x["mimeType"].(string)
			if c && m {
				return true
			}
		}
		for _, e := range x {
			if hasLegacyBlob(e) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if hasLegacyBlob(e) {
				return true
			}
		}
	}
	return false
}

// diffJSON compares cocoon's rendering of a record (getRecord and listRecords
// json.Marshal the reader's value) with atmos's (cbor.ToJSON of cbor.Unmarshal),
// after normalising both through encoding/json. It returns "" when they agree.
func diffJSON(cocoon map[string]any, atmos any, atmosErr error) string {
	if atmosErr != nil {
		return "atmos cannot decode: " + atmosErr.Error()
	}
	cj, err := json.Marshal(cocoon)
	if err != nil {
		return "cocoon json: " + err.Error()
	}
	aj, err := acbor.ToJSON(atmos)
	if err != nil {
		return "atmos cannot render: " + err.Error()
	}
	var x, y any
	if err := decodeJSONNumbers(cj, &x); err != nil {
		return "cocoon json reparse: " + err.Error()
	}
	if err := decodeJSONNumbers(aj, &y); err != nil {
		return "atmos json reparse: " + err.Error()
	}
	if reflect.DeepEqual(x, y) {
		return ""
	}
	return "json differs"
}

func decodeJSONNumbers(b []byte, v *any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("trailing data")
	}
	return nil
}

func (in *inspector) events() error {
	blobs := in.cat(KeyEventNonEmptyBlobs)
	empty := in.cat(KeyEventEmptyBlocks)
	rt := in.cat(KeyEventRoundTrip)
	return in.scan("event_records", "SELECT seq, type, data FROM event_records", func(rows *sql.Rows) error {
		var seq int64
		var ntyp sql.NullString
		var data []byte
		if err := rows.Scan(&seq, &ntyp, &data); err != nil {
			return err
		}
		typ := ntyp.String
		id := fmt.Sprintf("event seq=%d type=%s", seq, typ)
		rt.Scanned++
		if typ == "commit" {
			blobs.Scanned++
			empty.Scanned++
			var ic comatproto.SyncSubscribeRepos_Commit
			if err := ic.UnmarshalCBOR(bytes.NewReader(data)); err != nil {
				rt.flag("indigo cannot decode: "+err.Error(), id)
				return nil
			}
			if len(ic.Blobs) > 0 {
				blobs.flag(fmt.Sprintf("%d blobs", len(ic.Blobs)), id)
			}
			emptyBlocks := len(ic.Blocks) == 0
			if emptyBlocks {
				empty.flag("", id)
			}
			var ac acomatproto.SyncSubscribeRepos_Commit
			out, ok := checkRoundTrip(rt, id, data, &ac, emptyBlocks)
			if ok && emptyBlocks {
				// atmos always writes blocks, indigo omits it when empty.
				// Everything else must survive: indigo re-reading atmos's
				// bytes has to reproduce the stored bytes exactly.
				var back comatproto.SyncSubscribeRepos_Commit
				var buf bytes.Buffer
				if err := back.UnmarshalCBOR(bytes.NewReader(out)); err != nil {
					rt.flag("indigo cannot decode atmos re-encoding: "+err.Error(), id)
				} else if err := back.MarshalCBOR(&buf); err != nil {
					rt.flag("indigo cannot re-encode: "+err.Error(), id)
				} else if !bytes.Equal(buf.Bytes(), data) {
					rt.flag("re-encoded bytes differ beyond empty blocks", id)
				}
			}
			return nil
		}
		switch typ {
		case "sync":
			checkRoundTrip(rt, id, data, &acomatproto.SyncSubscribeRepos_Sync{}, false)
		case "identity":
			checkRoundTrip(rt, id, data, &acomatproto.SyncSubscribeRepos_Identity{}, false)
		case "account":
			checkRoundTrip(rt, id, data, &acomatproto.SyncSubscribeRepos_Account{}, false)
		default:
			rt.flag("unknown event type", id)
		}
		return nil
	})
}

type atmosEvent interface {
	UnmarshalCBOR([]byte) error
	MarshalCBOR() ([]byte, error)
}

// checkRoundTrip flags an event atmos cannot decode or re-encodes to different
// bytes. A commit with empty blocks is expected to differ (atmos always emits
// the field); the caller checks the rest of such a commit separately.
func checkRoundTrip(c *Category, id string, data []byte, ev atmosEvent, knownBlocksDiff bool) ([]byte, bool) {
	if err := ev.UnmarshalCBOR(data); err != nil {
		c.flag("atmos cannot decode: "+err.Error(), id)
		return nil, false
	}
	out, err := ev.MarshalCBOR()
	if err != nil {
		c.flag("atmos cannot re-encode: "+err.Error(), id)
		return nil, false
	}
	if !bytes.Equal(out, data) && !knownBlocksDiff {
		c.flag("re-encoded bytes differ", id)
		return out, false
	}
	return out, true
}

var digits = regexp.MustCompile(`[0-9]+`)

// normalizeReason collapses numbers (offsets, lengths) so that reasons group.
func normalizeReason(s string) string {
	s = digits.ReplaceAllString(s, "N")
	if len(s) > 160 {
		s = s[:160]
	}
	return strings.TrimSpace(s)
}
