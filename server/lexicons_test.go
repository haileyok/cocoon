package server

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"log/slog"
	"maps"
	"net"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/scopes"
	"github.com/jcalabro/atmos"
	"golang.org/x/net/dns/dnsmessage"
)

// lexiconDNS makes r find did as the authority of all lexicons.
func lexiconDNS(t *testing.T, r scopes.PermissionSetResolver, did string) {
	t.Helper()
	answer := func(conn net.Conn) error {
		defer conn.Close()
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return err
		}
		b := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, b); err != nil {
			return err
		}
		var msg dnsmessage.Message
		if err := msg.Unpack(b); err != nil {
			return err
		}
		q := msg.Questions[0]
		msg.Header.Response, msg.Header.RecursionAvailable, msg.Additionals = true, true, nil
		msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class}, Body: &dnsmessage.TXTResource{TXT: []string{"did=" + did}}}}
		b, err := msg.AppendPack(make([]byte, 2))
		if err != nil {
			return err
		}
		binary.BigEndian.PutUint16(b, uint16(len(b)-2))
		_, err = conn.Write(b)
		return err
	}
	f := reflect.ValueOf(r).Elem().FieldByName("dns").FieldByName("Resolver")
	dns := (*net.Resolver)(unsafe.Pointer(f.UnsafeAddr()))
	dns.PreferGo = true
	dns.Dial = func(context.Context, string, string) (net.Conn, error) {
		here, there := net.Pipe()
		go func() {
			if err := answer(there); err != nil {
				t.Error(err)
			}
		}()
		return here, nil
	}
}

// Apps with a permission set whose author deletes it, or whose server fails, go on
// working, also after a restart. An author can withdraw a set by publishing another.
func TestDeletedPermissionSets(t *testing.T) {
	const nsid, scope = "com.example.basic", "atproto include:com.example.basic"
	path := filepath.Join(t.TempDir(), "pds.db")
	var alice *testAccount
	start := func() *Server {
		t.Helper()
		s := newServerFromArgsWithLogger(t, "test", slog.New(slog.DiscardHandler), func(a *Args) { a.DbName = path })
		if err := s.Migrate(t.Context()); err != nil {
			t.Fatal(err)
		}
		s.addRoutes()
		if alice == nil {
			alice = s.createTestAccount(t, "alice.pds.test")
			s.seedGenesisRepo(t, alice.Did, alice.SigningKey)
		}
		lexiconDNS(t, s.scopeResolver, alice.Did)
		return s
	}
	put := func(s *Server, op OpType, main map[string]any) {
		t.Helper()
		record := MarshalableMap{"$type": "com.atproto.lexicon.schema", "lexicon": int64(1), "id": nsid, "defs": map[string]any{"main": main}}
		o := Op{Type: op, Collection: "com.atproto.lexicon.schema", Rkey: strPtr(nsid), Record: &record}
		if op == OpTypeDelete {
			o.Record = nil
		}
		mustApply(t, s, alice.Did, o)
	}
	par := func(s *Server, want int) {
		t.Helper()
		if code, body := postPar(t, s, scope); code != want || want == 400 && body["error"] != "invalid_scope" {
			t.Errorf("%d %v, want %d", code, body, want)
		}
	}
	token := func(s *Server) {
		t.Helper()
		resp, refresh := oauthTokenFlow(t, s, alice, loopbackClient(scope), scope)
		if want := "repo:com.example.thing atproto"; resp.Scope != want || refresh().Scope != want {
			t.Errorf("issued %q, want %q", resp.Scope, want)
		}
		if err := s.db.Exec(t.Context(), "DELETE FROM oauth_tokens", nil).Error; err != nil {
			t.Fatal(err)
		}
	}
	basic := map[string]any{"type": "permission-set", "permissions": []any{
		map[string]any{"type": "permission", "resource": "repo", "collection": []any{"com.example.thing"}},
	}}

	s := start()
	par(s, 400)
	put(s, OpTypeCreate, basic)
	s = start()
	par(s, 201)
	token(s)
	put(s, OpTypeDelete, nil)
	s = start()
	par(s, 201)
	token(s)
	put(s, OpTypeCreate, map[string]any{"type": "token"})
	s = start()
	par(s, 400)
	put(s, OpTypeDelete, nil)
	par(start(), 400)

	// It is only for when a lookup fails: without it, all others work.
	s = start()
	put(s, OpTypeCreate, basic)
	if err := s.db.Exec(t.Context(), "DROP TABLE lexicons", nil).Error; err != nil {
		t.Fatal(err)
	}
	par(s, 201)
	token(s)
}

// A mistake here that lets a lookup panic is for the log, not for the client.
func TestLookupPanic(t *testing.T) {
	var logged lockedBuffer
	before, output, flags := slog.Default(), log.Writer(), log.Flags()
	t.Cleanup(func() {
		slog.SetDefault(before)
		log.SetOutput(output) // SetDefault changes it too
		log.SetFlags(flags)
	})
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	s, account := endpointTestServer(t)
	r := scopes.NewLexiconResolver()
	r.SetLocalLexiconReader(func(context.Context, atmos.DID, atmos.NSID) ([]byte, bool, error) { panic("some detail") })
	lexiconDNS(t, r, account.Did)
	s.scopeResolver = r
	const scope = "atproto include:com.example.basic space:com.example.board"
	want := map[string]string{"error": "invalid_scope", "error_description": "Unable to resolve Lexicon schema com.example.basic"}
	for range 2 {
		if code, body := postPar(t, s, scope); code != 400 || !maps.Equal(body, want) {
			t.Errorf("%d %q", code, body)
		}
	}
	if got := logged.String(); strings.Count(got, "some detail") != 1 || !strings.Contains(got, "com.example.basic") || !strings.Contains(got, "lookup_cache.go") {
		t.Errorf("logged %s", got)
	}
	// The error behind the answer says no more either.
	if _, err := s.issueScope(t.Context(), scope, account.Did); err == nil || err.Error() != "lexicon com.example.basic: the lookup failed" {
		t.Errorf("got %v", err)
	}
}

// lexiconRows are the names in the database, each with its account and its age in hours.
func lexiconRows(t *testing.T, s *Server) []string {
	t.Helper()
	var rows []models.Lexicon
	if err := s.db.Raw(t.Context(), "SELECT * FROM lexicons ORDER BY nsid", nil).Scan(&rows).Error; err != nil {
		t.Fatal(err)
	}
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = fmt.Sprintf("%s %s %d", r.Nsid, r.Did, (time.Now().Unix()-r.UsedAt)/3600)
	}
	return out
}

func eachLexiconStore(t *testing.T, fn func(t *testing.T, s *Server, store lexiconStore)) {
	eachBackend(t, func(t *testing.T, backend string) {
		s := newTestServer(t)
		if backend == "postgres" {
			pg := postgresTestDB(t)
			if err := pg.AutoMigrate(&models.Lexicon{}); err != nil {
				t.Fatal(err)
			}
			s.db, s.evtpersister = db.NewDB(pg), &DbPersister{Db: pg}
		}
		fn(t, s, lexiconStore{s})
	})
}

func TestLexiconStore(t *testing.T) {
	eachLexiconStore(t, func(t *testing.T, s *Server, store lexiconStore) {
		ctx := t.Context()
		expect := func(when, doc string, rows ...string) {
			t.Helper()
			if got := lexiconRows(t, s); !slices.Equal(got, rows) {
				t.Errorf("%s: %q, want %q", when, got, rows)
			}
			if got := store.Last(ctx, "a.b.c", nil); got != doc || store.Has(ctx, "a.b.c") != (doc != "") {
				t.Errorf("%s: the document is %.100q, want %.100q", when, got, doc)
			}
		}
		age := func(hours int) {
			t.Helper()
			if err := s.db.Exec(ctx, "UPDATE lexicons SET used_at = used_at - ?", nil, 3600*hours).Error; err != nil {
				t.Fatal(err)
			}
		}
		// Anybody can have a lexicon looked up, so that doesn't write without a need.
		withoutWrites := func(do func()) {
			writes := s.evtpersister
			s.evtpersister = nil
			do()
			s.evtpersister = writes
		}
		withoutWrites(func() { store.Replace(ctx, "a.b.c", "one") })
		expect("nothing to replace", "")
		store.Keep(ctx, "did:a", "a.b.c", "one")
		store.Keep(ctx, "did:b", "a.b.d", "other")
		withoutWrites(func() { store.Replace(ctx, "a.b.c", "one") })
		expect("kept", "one", "a.b.c did:a 0", "a.b.d did:b 0")
		store.Replace(ctx, "a.b.c", "two é")
		age(20)
		// The document of a token can be from before it was replaced.
		withoutWrites(func() { store.Keep(ctx, "did:b", "a.b.c", "one") })
		expect("used again", "two é", "a.b.c did:a 20", "a.b.d did:b 20")
		age(5)
		store.Keep(ctx, "did:b", "a.b.c", "one")
		expect("used after a day", "two é", "a.b.c did:a 0", "a.b.d did:b 25")
		large := strings.Repeat("a", maxLexiconSize)
		store.Replace(ctx, "a.b.c", large)
		store.Keep(ctx, "did:a", "a.b.large", large+"a")
		expect("large", large, "a.b.c did:a 0", "a.b.d did:b 25")
		// One that is too large replaces the one before too.
		store.Replace(ctx, "a.b.c", large+"a")
		expect("too large", "", "a.b.d did:b 25")

		ended, end := context.WithCancel(ctx)
		end()
		store.Keep(ended, "did:a", "a.b.c", "one")
		expect("nobody there", "", "a.b.d did:b 25")
	})
}

// A flood of names costs the account that causes it its own.
func TestLexiconLimits(t *testing.T) {
	eachLexiconStore(t, func(t *testing.T, s *Server, store lexiconStore) {
		fill := func(did string, n, hours, size int) {
			t.Helper()
			rows := make([]models.Lexicon, n)
			for i := range rows {
				rows[i] = models.Lexicon{Nsid: fmt.Sprintf("%s.n%04d", strings.ReplaceAll(did, ":", "."), i), Did: did, UsedAt: time.Now().Unix() - int64(3600*hours) + int64(i), Document: make([]byte, size)}
			}
			if err := s.db.Client().CreateInBatches(rows, 100).Error; err != nil {
				t.Fatal(err)
			}
		}
		count := func(when string, want ...string) {
			t.Helper()
			counts := map[string]int{}
			for _, row := range lexiconRows(t, s) {
				counts[strings.Fields(row)[1]]++
			}
			var got []string
			for did, n := range counts {
				got = append(got, fmt.Sprintf("%s %d", did, n))
			}
			if slices.Sort(got); !slices.Equal(got, want) {
				t.Errorf("%s: %q, want %q", when, got, want)
			}
		}
		fill("did:old", 10, 100, 10)
		fill("did:flood", maxLexicons-10, 1, 10)
		store.Keep(t.Context(), "did:new", "a.b.c", "doc")
		count("one more", "did:flood 989", "did:new 1", "did:old 10")
		if store.Has(t.Context(), "did.flood.n0000") || !store.Has(t.Context(), "did.flood.n0001") {
			t.Error("it wasn't the oldest that went")
		}
		store.Keep(t.Context(), "did:flood", "a.b.d", "doc")
		count("one more of the same", "did:flood 989", "did:new 1", "did:old 10")
		if !store.Has(t.Context(), "a.b.d") {
			t.Error("the new one went")
		}

		if err := s.db.Exec(t.Context(), "DELETE FROM lexicons WHERE did = 'did:flood'", nil).Error; err != nil {
			t.Fatal(err)
		}
		// 127 of these are just over 16 MB with the others.
		fill("did:flood", 127, 1, maxLexiconSize)
		count("large", "did:flood 127", "did:new 1", "did:old 10")
		store.Replace(t.Context(), "a.b.c", strings.Repeat("a", maxLexiconSize))
		count("large, and one more", "did:flood 126", "did:new 1", "did:old 10")
		if store.Has(t.Context(), "did.flood.n0000") {
			t.Error("it wasn't the oldest that went")
		}
	})
}

// keptSets are sets and space types that say what is kept of them.
type keptSets struct {
	publishedSets
	kept []string
}

func (k *keptSets) Keep(_ context.Context, did string, nsids []string) {
	k.kept = append(k.kept, did+" "+strings.Join(nsids, " "))
}

func (k *keptSets) ResolveSpaceCollections(context.Context, string) ([]string, error) {
	return []string{"com.example.record"}, nil
}

func (k *keptSets) ResolveSpacePermissions(context.Context, string) ([]*scopes.SpacePermission, error) {
	return []*scopes.SpacePermission{scopes.ParseSpacePermission("space:com.example.inset")}, nil
}

func TestTokensKeepLexicons(t *testing.T) {
	s, account := endpointTestServer(t)
	sets := &keptSets{}
	sets.publish("com.example.auth", repoPerm("com.example.thing"))
	s.scopeResolver = sets
	const scope = "atproto include:com.example.auth?aud=did:web:a.example.com%23a include:com.example.auth space:com.example.board space:com.example.other?collection=com.example.x repo:com.example.y"
	if code, body := postPar(t, s, scope); code != 201 || len(sets.kept) != 0 {
		t.Errorf("%d %v, kept %q before there is a token", code, body, sets.kept)
	}
	_, refresh := oauthTokenFlow(t, s, account, loopbackClient(scope), scope)
	want := account.Did + " com.example.auth com.example.board com.example.other com.example.inset"
	if len(sets.kept) != 1 || sets.kept[0] != want {
		t.Errorf("kept %q, want %q", sets.kept, want)
	}
	refresh()
	if len(sets.kept) != 2 || sets.kept[1] != want {
		t.Errorf("kept %q after a refresh, want %q", sets.kept, want)
	}
	// One token doesn't take many.
	var many []string
	for i := range 30 {
		many = append(many, fmt.Sprintf("include:com.example.n%d", i))
	}
	s.keepLexicons(t.Context(), account.Did, strings.Join(many, " "), "")
	if n := len(strings.Fields(sets.kept[2])) - 1; n != 20 {
		t.Errorf("one token has %d kept", n)
	}
	// Those of an account go with it.
	lexiconStore{s}.Keep(t.Context(), account.Did, "com.example.auth", "doc")
	lexiconStore{s}.Keep(t.Context(), "did:plc:other", "com.example.board", "doc")
	if err := s.deleteAccount(t.Context(), account.Did, nil); err != nil {
		t.Fatal(err)
	}
	if rows := lexiconRows(t, s); !slices.Equal(rows, []string{"com.example.board did:plc:other 0"}) {
		t.Errorf("left %q", rows)
	}
}
