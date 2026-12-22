// Command plcstub is a minimal, unauthenticated PLC directory for local perf
// runs. It accepts any operation POSTed to /{did}, keeps the history in memory
// and in an append-only JSON-lines log (so a seeded snapshot can be restored),
// and serves the endpoints cocoon reads: /{did}, /{did}/data and
// /{did}/log/audit.
//
// It does not verify signatures, prev links or DID derivation. Never point a
// real PDS at it.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/plc"
	"github.com/jcalabro/atmos/cbor"
)

type entry struct {
	DID       string          `json:"did"`
	Operation json.RawMessage `json:"operation"`
	CID       string          `json:"cid"`
	CreatedAt string          `json:"createdAt"`
}

type store struct {
	mu   sync.RWMutex
	ops  map[string][]entry
	logf *os.File
}

func (s *store) load(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	n := 0
	for sc.Scan() {
		var e entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return fmt.Errorf("%s line %d: %w", path, n+1, err)
		}
		s.ops[e.DID] = append(s.ops[e.DID], e)
		n++
	}
	if err := sc.Err(); err != nil {
		return err
	}
	s.logf = f
	log.Printf("plcstub: loaded %d operations for %d DIDs from %s", n, len(s.ops), path)
	return nil
}

func (s *store) add(did string, raw []byte) (entry, error) {
	var op plc.Operation
	if err := json.Unmarshal(raw, &op); err != nil {
		return entry{}, err
	}
	b, err := op.MarshalCBOR()
	if err != nil {
		return entry{}, err
	}
	e := entry{
		DID:       did,
		Operation: json.RawMessage(raw),
		CID:       cbor.ComputeCID(cbor.CodecDagCBOR, b).String(),
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	line, err := json.Marshal(e)
	if err != nil {
		return entry{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.logf != nil {
		if _, err := s.logf.Write(append(line, '\n')); err != nil {
			return entry{}, err
		}
	}
	s.ops[did] = append(s.ops[did], e)
	return e, nil
}

func (s *store) last(did string) (entry, plc.Operation, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	es := s.ops[did]
	if len(es) == 0 {
		return entry{}, plc.Operation{}, false
	}
	e := es[len(es)-1]
	var op plc.Operation
	_ = json.Unmarshal(e.Operation, &op)
	return e, op, true
}

func didDoc(did string, op plc.Operation) identity.DidDoc {
	doc := identity.DidDoc{
		Context:     []string{"https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1", "https://w3id.org/security/suites/secp256k1-2019/v1"},
		Id:          did,
		AlsoKnownAs: op.AlsoKnownAs,
	}
	names := make([]string, 0, len(op.VerificationMethods))
	for k := range op.VerificationMethods {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		doc.VerificationMethods = append(doc.VerificationMethods, identity.DidDocVerificationMethod{
			Id:                 did + "#" + k,
			Type:               "Multikey",
			Controller:         did,
			PublicKeyMultibase: strings.TrimPrefix(op.VerificationMethods[k], "did:key:"),
		})
	}
	snames := make([]string, 0, len(op.Services))
	for k := range op.Services {
		snames = append(snames, k)
	}
	sort.Strings(snames)
	for _, k := range snames {
		doc.Service = append(doc.Service, identity.DidDocService{
			Id:              "#" + k,
			Type:            op.Services[k].Type,
			ServiceEndpoint: op.Services[k].Endpoint,
		})
	}
	return doc
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *store) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/")
	did, rest, _ := strings.Cut(path, "/")
	if path == "_health" {
		writeJSON(w, 200, map[string]string{"version": "plcstub"})
		return
	}
	if !strings.HasPrefix(did, "did:plc:") {
		writeJSON(w, 404, map[string]string{"message": "not found"})
		return
	}
	switch {
	case r.Method == http.MethodPost && rest == "":
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			writeJSON(w, 400, map[string]string{"message": err.Error()})
			return
		}
		if _, err := s.add(did, raw); err != nil {
			writeJSON(w, 400, map[string]string{"message": err.Error()})
			return
		}
		w.WriteHeader(200)
	case r.Method == http.MethodGet && rest == "":
		_, op, ok := s.last(did)
		if !ok {
			writeJSON(w, 404, map[string]string{"message": "DID not registered: " + did})
			return
		}
		if op.Type == "plc_tombstone" {
			writeJSON(w, 410, map[string]string{"message": "DID not available: " + did})
			return
		}
		writeJSON(w, 200, didDoc(did, op))
	case r.Method == http.MethodGet && rest == "data":
		_, op, ok := s.last(did)
		if !ok {
			writeJSON(w, 404, map[string]string{"message": "DID not registered: " + did})
			return
		}
		writeJSON(w, 200, identity.DidData{
			Did:                 did,
			VerificationMethods: op.VerificationMethods,
			RotationKeys:        op.RotationKeys,
			AlsoKnownAs:         op.AlsoKnownAs,
			Services:            op.Services,
		})
	case r.Method == http.MethodGet && (rest == "log/audit" || rest == "log" || rest == "log/last"):
		s.mu.RLock()
		es := append([]entry(nil), s.ops[did]...)
		s.mu.RUnlock()
		if len(es) == 0 {
			writeJSON(w, 404, map[string]string{"message": "DID not registered: " + did})
			return
		}
		switch rest {
		case "log/last":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(es[len(es)-1].Operation)
		case "log":
			ops := make([]json.RawMessage, len(es))
			for i, e := range es {
				ops[i] = e.Operation
			}
			writeJSON(w, 200, ops)
		default:
			type auditEntry struct {
				DID       string          `json:"did"`
				Operation json.RawMessage `json:"operation"`
				CID       string          `json:"cid"`
				Nullified bool            `json:"nullified"`
				CreatedAt string          `json:"createdAt"`
			}
			out := make([]auditEntry, len(es))
			for i, e := range es {
				out[i] = auditEntry{DID: e.DID, Operation: e.Operation, CID: e.CID, CreatedAt: e.CreatedAt}
			}
			writeJSON(w, 200, out)
		}
	default:
		writeJSON(w, 404, map[string]string{"message": "not found"})
	}
}

func main() {
	addr := flag.String("addr", "127.0.0.1:2582", "listen address")
	logPath := flag.String("log", "plc-ops.jsonl", "append-only operation log (loaded on start)")
	flag.Parse()

	s := &store{ops: map[string][]entry{}}
	if err := s.load(*logPath); err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Addr: *addr, Handler: s, ReadHeaderTimeout: 10 * time.Second}
	log.Printf("plcstub: listening on %s", *addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
