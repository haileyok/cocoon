package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/lexicon"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/scopes"
	"github.com/haileyok/cocoon/space"
	"github.com/jcalabro/atmos/cbor"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/labstack/echo/v4"
)

// Space record writes and reads (com.atproto.space.*), following the
// reference PDS (packages/pds/src/api/com/atproto/space) at
// bluesky-social/atproto d4def6e9.

const spaceMaxWrites = 200

// applyWritesPrefix starts the $type of each write and result of applyWrites.
const applyWritesPrefix = "com.atproto.space.applyWrites#"

func (s *Server) accountSigner(repo models.Repo) (atcrypto.PrivateKey, error) {
	return atcrypto.ParsePrivateK256(repo.SigningKey)
}

// bindSpaceRecords is xrpc.Bind for a method whose body holds records. records
// returns them from the bound body, in order. As in the reference, every one is
// turned into lexicon data before anything in the body is used.
func bindSpaceRecords(e echo.Context, nsid string, in any, records func() []*recordInput) error {
	if err := bindRecordWrite(e, nsid, in); err != nil {
		return err
	}
	for _, r := range records() {
		var err error
		if r.record, err = parseRecordInput(r.raw, r.path[1:]); err != nil {
			return spaceRecordError(err)
		}
	}
	return nil
}

// spaceRecordError answers a record that was refused, as recordWriteError does
// for the public methods.
func spaceRecordError(err error) error {
	var input lexdata.InputError
	var write invalidWriteError
	if errors.As(err, &input) || errors.As(err, &write) {
		return xrpc.ErrInvalidRequest(err.Error())
	}
	return err
}

// prepareSpaceWrite readies a create or update of a record as prepareRecord does
// for a public one: it is validated, and gets a $type and a key if it has none.
func (s *Server) prepareSpaceWrite(did string, ref space.Ref, action string, in *recordInput) (spaceWrite, error) {
	p, err := s.repoman.prepareRecord(*in)
	if err != nil {
		return spaceWrite{}, spaceRecordError(err)
	}
	w := spaceWrite{
		Action: action, Collection: in.collection, Rkey: p.rkey, Uri: ref.RecordURI(did, in.collection, p.rkey),
		Record: &space.SerializedRecord{Collection: in.collection, Rkey: p.rkey, Cid: p.cid, Bytes: p.cbor},
	}
	if p.status != nil {
		w.Status = *p.status
	}
	if w.Blobs, err = lexdata.InputBlobs(in.record); err != nil {
		return spaceWrite{}, spaceRecordError(err)
	}
	return w, nil
}

func prepareSpaceDelete(did string, ref space.Ref, collection, rkey string) spaceWrite {
	return spaceWrite{Action: "delete", Collection: collection, Rkey: rkey, Uri: ref.RecordURI(did, collection, rkey)}
}

// commitSpaceWrites applies writes to the caller's repo in one transaction,
// then sends notifyRepoUpdate to the authority.
//
// The notification goes out after the account's write lock is released, as the
// reference notifies outside its transaction: the user chose the authority, and
// one that is slow or dead must hold up this request only. Notifications of two
// commits can therefore arrive in either order. The authority keeps the newest
// rev it has seen and answers an older one without recording or forwarding it,
// and so does the retry queue.
func (s *Server) commitSpaceWrites(e echo.Context, did string, ref space.Ref, fn func(st *spaceStore) ([]spaceWrite, error)) (*spaceCommit, []spaceWrite, error) {
	var commit *spaceCommit
	var writes []spaceWrite
	err := s.spaceWriteTx(e.Request().Context(), did, func(st *spaceStore) error {
		var err error
		writes, err = fn(st)
		if err != nil {
			return err
		}
		commit, err = st.applyWrites(ref, writes)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	// As in the reference, a notification that could neither be sent nor
	// queued fails the request, though the write has landed.
	if err := s.fireNotifyRepoUpdate(ref, did, commit); err != nil {
		return nil, nil, err
	}
	return commit, writes, nil
}

func writeResult(w spaceWrite) map[string]any {
	out := map[string]any{"uri": w.Uri, "cid": w.Record.Cid.String()}
	if w.Status != "" {
		out["validationStatus"] = w.Status
	}
	return out
}

type spaceRecordInput struct {
	Space      string          `json:"space"`
	Repo       string          `json:"repo"`
	Collection string          `json:"collection"`
	Rkey       *string         `json:"rkey"`
	Validate   *bool           `json:"validate"`
	Record     json.RawMessage `json:"record"`

	record recordInput
}

func (in *spaceRecordInput) records() []*recordInput {
	in.record = recordInput{collection: in.Collection, rkey: in.Rkey, raw: in.Record, validate: in.Validate, path: ".record"}
	return []*recordInput{&in.record}
}

func (s *Server) handleSpaceCreateRecord(e echo.Context) error {
	body, err := func() (any, error) {
		a, err := accountAuth(e)
		if err != nil {
			return nil, err
		}
		if err := assertSpaceWriter(a); err != nil {
			return nil, err
		}
		var in spaceRecordInput
		if err := bindSpaceRecords(e, "com.atproto.space.createRecord", &in, in.records); err != nil {
			return nil, err
		}
		if err := s.spendSpaceWritePoints(e, a.did, 3); err != nil {
			return nil, err
		}
		ref, err := toSpaceRef(in.Space)
		if err != nil {
			return nil, err
		}
		if in.Repo != a.did {
			return nil, errForbidden("repo must match authenticated user")
		}
		if err := assertNotPolicyRecord(in.Collection); err != nil {
			return nil, err
		}
		if err := a.assertSpaceRef(ref, scopes.SpaceMatch{Action: "create", Collection: in.Collection}); err != nil {
			return nil, err
		}
		w, err := s.prepareSpaceWrite(a.did, ref, "create", &in.record)
		if err != nil {
			return nil, err
		}
		if _, _, err := s.commitSpaceWrites(e, a.did, ref, func(*spaceStore) ([]spaceWrite, error) { return []spaceWrite{w}, nil }); err != nil {
			return nil, err
		}
		return writeResult(w), nil
	}()
	return writeSpaceResult(e, body, err)
}

func (s *Server) handleSpacePutRecord(e echo.Context) error {
	body, err := func() (any, error) {
		a, err := accountAuth(e)
		if err != nil {
			return nil, err
		}
		if err := assertSpaceWriter(a); err != nil {
			return nil, err
		}
		var in spaceRecordInput
		if err := bindSpaceRecords(e, "com.atproto.space.putRecord", &in, in.records); err != nil {
			return nil, err
		}
		if err := s.spendSpaceWritePoints(e, a.did, 2); err != nil {
			return nil, err
		}
		ref, err := toSpaceRef(in.Space)
		if err != nil {
			return nil, err
		}
		if in.Repo != a.did {
			return nil, errForbidden("repo must match authenticated user")
		}
		if err := assertNotPolicyRecord(in.Collection); err != nil {
			return nil, err
		}
		// Prepared before the transaction, which holds up every other write. A
		// record that is refused is only answered once the scope is checked.
		w, prepareErr := s.prepareSpaceWrite(a.did, ref, "", &in.record)
		_, _, err = s.commitSpaceWrites(e, a.did, ref, func(st *spaceStore) ([]spaceWrite, error) {
			// Resolve to what this write is, so an app granted only update
			// isn't asked for create too.
			exists, err := st.hasRecord(ref.RecordURI(a.did, in.Collection, *in.Rkey))
			if err != nil {
				return nil, err
			}
			w.Action = "create"
			if exists {
				w.Action = "update"
			}
			if err := a.assertSpaceRef(ref, scopes.SpaceMatch{Action: w.Action, Collection: in.Collection}); err != nil {
				return nil, err
			}
			if prepareErr != nil {
				return nil, prepareErr
			}
			return []spaceWrite{w}, nil
		})
		if err != nil {
			return nil, err
		}
		return writeResult(w), nil
	}()
	return writeSpaceResult(e, body, err)
}

func (s *Server) handleSpaceDeleteRecord(e echo.Context) error {
	body, err := func() (any, error) {
		a, err := accountAuth(e)
		if err != nil {
			return nil, err
		}
		if err := assertSpaceWriter(a); err != nil {
			return nil, err
		}
		var in spaceRecordInput
		if err := xrpc.Bind(e, "com.atproto.space.deleteRecord", &in); err != nil {
			return nil, err
		}
		if err := s.spendSpaceWritePoints(e, a.did, 1); err != nil {
			return nil, err
		}
		ref, err := toSpaceRef(in.Space)
		if err != nil {
			return nil, err
		}
		if in.Repo != a.did {
			return nil, errForbidden("repo must match authenticated user")
		}
		if err := assertNotPolicyRecord(in.Collection); err != nil {
			return nil, err
		}
		if err := a.assertSpaceRef(ref, scopes.SpaceMatch{Action: "delete", Collection: in.Collection}); err != nil {
			return nil, err
		}
		w := prepareSpaceDelete(a.did, ref, in.Collection, *in.Rkey)
		// Idempotent, as com.atproto.repo.deleteRecord is.
		_, _, err = s.commitSpaceWrites(e, a.did, ref, func(st *spaceStore) ([]spaceWrite, error) {
			exists, err := st.hasRecord(w.Uri)
			if err != nil || !exists {
				return nil, err
			}
			return []spaceWrite{w}, nil
		})
		if err != nil {
			return nil, err
		}
		return map[string]any{}, nil
	}()
	return writeSpaceResult(e, body, err)
}

func (s *Server) handleSpaceApplyWrites(e echo.Context) error {
	body, err := func() (any, error) {
		a, err := accountAuth(e)
		if err != nil {
			return nil, err
		}
		if err := assertSpaceWriter(a); err != nil {
			return nil, err
		}
		var in struct {
			Space    string `json:"space"`
			Repo     string `json:"repo"`
			Validate *bool  `json:"validate"`
			Writes   []struct {
				Type       string          `json:"$type"`
				Collection string          `json:"collection"`
				Rkey       *string         `json:"rkey"`
				Value      json.RawMessage `json:"value"`
			} `json:"writes"`
		}
		var records []*recordInput // nil for a delete
		if err := bindSpaceRecords(e, "com.atproto.space.applyWrites", &in, func() (list []*recordInput) {
			records = make([]*recordInput, len(in.Writes))
			for i, w := range in.Writes {
				if w.Type != applyWritesPrefix+"delete" {
					records[i] = &recordInput{collection: w.Collection, rkey: w.Rkey, raw: w.Value, validate: in.Validate, path: fmt.Sprintf(".writes[%d].value", i)}
					list = append(list, records[i])
				}
			}
			return list
		}); err != nil {
			return nil, err
		}
		points := 0
		for _, w := range in.Writes {
			switch strings.TrimPrefix(w.Type, applyWritesPrefix) {
			case "create":
				points += 3
			case "update":
				points += 2
			case "delete":
				points++
			}
		}
		if err := s.spendSpaceWritePoints(e, a.did, points); err != nil {
			return nil, err
		}
		ref, err := toSpaceRef(in.Space)
		if err != nil {
			return nil, err
		}
		if in.Repo != a.did {
			return nil, errForbidden("repo must match authenticated user")
		}
		if len(in.Writes) > spaceMaxWrites {
			return nil, errInvalid("", "Too many writes. Max: %d", spaceMaxWrites)
		}
		prepared := make([]spaceWrite, len(in.Writes))
		for i, w := range in.Writes {
			action := strings.TrimPrefix(w.Type, applyWritesPrefix)
			if action == "delete" {
				prepared[i] = prepareSpaceDelete(a.did, ref, w.Collection, *w.Rkey)
			} else {
				p, err := s.prepareSpaceWrite(a.did, ref, action, records[i])
				if err != nil {
					return nil, err
				}
				prepared[i] = p
			}
		}
		for _, w := range prepared {
			if err := assertNotPolicyRecord(w.Collection); err != nil {
				return nil, err
			}
			if err := a.assertSpaceRef(ref, scopes.SpaceMatch{Action: w.Action, Collection: w.Collection}); err != nil {
				return nil, err
			}
		}
		if _, _, err := s.commitSpaceWrites(e, a.did, ref, func(*spaceStore) ([]spaceWrite, error) { return prepared, nil }); err != nil {
			return nil, err
		}
		results := make([]map[string]any, len(prepared))
		for i, w := range prepared {
			switch w.Action {
			case "delete":
				results[i] = map[string]any{"$type": applyWritesPrefix + "deleteResult"}
			default:
				r := writeResult(w)
				r["$type"] = applyWritesPrefix + w.Action + "Result"
				results[i] = r
			}
		}
		return map[string]any{"results": results}, nil
	}()
	return writeSpaceResult(e, body, err)
}

// assertSpaceWriter refuses writes from an account that may not write now. It
// goes by the account as it was authenticated; spaceWriteTx checks again when
// the write has its turn.
func assertSpaceWriter(a *spaceAuth) error { return assertAccountWrites(&a.repo.Repo, false) }

// assertSpaceImporter is assertSpaceWriter for the import methods, which a
// deactivated account may use.
func assertSpaceImporter(a *spaceAuth) error { return assertAccountWrites(&a.repo.Repo, true) }

func assertAccountWrites(account *models.Repo, deactivatedOK bool) error {
	if account.Deactivated && !deactivatedOK {
		return errAuthRequired("AccountDeactivated", "Account is deactivated")
	}
	if account.TakenDown() {
		return errAuthRequired("AccountTakedown", "Account has been taken down")
	}
	return nil
}

// assertRepoAvailability checks the repo being read exists and is available.
// The admin may read any repo, and the owner their own deactivated one.
func (s *Server) assertRepoAvailability(e echo.Context, a *spaceAuth, did string) (*models.RepoActor, error) {
	repo, err := s.getRepoActorByDid(e.Request().Context(), did)
	if err != nil {
		if notFound(err) {
			return nil, errInvalid("RepoNotFound", "Could not find repo for DID: %s", did)
		}
		return nil, err
	}
	if a.admin {
		return repo, nil
	}
	isSelf := isSpaceSelfRead(a, did)
	if takenDown, err := s.isTakenDown(did); err != nil {
		return nil, err
	} else if takenDown && !(isSelf && exportSelf(e)) {
		return nil, errInvalid("RepoTakendown", "Repo has been takendown: %s", did)
	}
	if repo.Repo.Deactivated && !isSelf {
		return nil, errInvalid("RepoDeactivated", "Repo has been deactivated: %s", did)
	}
	return repo, nil
}

type spaceReadParams struct {
	auth  *spaceAuth
	ref   space.Ref
	repo  string
	query *lexicon.Params
}

// exportSelf marks a request from a space export method (getRepo, listBlobs,
// getBlob): a taken-down account may still export its own space data, but
// read nothing else.
func exportSelf(e echo.Context) bool {
	ok, _ := e.Get("spaceExport").(bool)
	return ok
}

// spaceExportAuth is spaceReadAuth for the export methods.
func (s *Server) spaceExportAuth(e echo.Context, nsid string) (*spaceReadParams, error) {
	e.Set("spaceExport", true)
	return s.spaceReadAuth(e, nsid)
}

// spaceReadAuth authenticates a space read (an account session, a space
// credential or the admin password) and checks the caller may read the repo it
// names.
func (s *Server) spaceReadAuth(e echo.Context, nsid string) (*spaceReadParams, error) {
	a, err := s.spaceAuthFromRequest(e)
	if err != nil {
		return nil, err
	}
	q, err := xrpc.GetParams(e, nsid)
	if err != nil {
		return nil, err
	}
	ref, err := toSpaceRef(q.String("space"))
	if err != nil {
		return nil, err
	}
	repo := q.String("repo")
	if err := assertSpaceRead(a, ref, repo); err != nil {
		return nil, err
	}
	if _, err := s.assertRepoAvailability(e, a, repo); err != nil {
		return nil, err
	}
	return &spaceReadParams{auth: a, ref: ref, repo: repo, query: q}, nil
}

func decodeSpaceValue(b []byte) (map[string]any, error) {
	return lexdata.DecodeCBOR(b)
}

func (s *Server) handleSpaceGetRecord(e echo.Context) error {
	body, err := func() (any, error) {
		p, err := s.spaceReadAuth(e, "com.atproto.space.getRecord")
		if err != nil {
			return nil, err
		}
		mac, err := s.spaceMacRequest(e, p, space.RecordMacProfile)
		if err != nil {
			return nil, err
		}
		uri := p.ref.RecordURI(p.repo, p.query.String("collection"), p.query.String("rkey"))
		rec, err := s.spaceStore(nil, p.repo).getRecord(uri)
		if err != nil {
			return nil, err
		}
		if rec == nil {
			return nil, errInvalid("RecordNotFound", "Could not locate record: %s", uri)
		}
		val, err := decodeSpaceValue(rec.Value)
		if err != nil {
			return nil, err
		}
		c, err := cbor.ParseCIDString(rec.Cid)
		if err != nil {
			return nil, err
		}
		setRecordMac(e, mac, uri, c)
		return map[string]any{"uri": uri, "cid": rec.Cid, "value": val}, nil
	}()
	return writeSpaceResult(e, body, err)
}

func (s *Server) handleSpaceListRecords(e echo.Context) error {
	body, err := func() (any, error) {
		p, err := s.spaceReadAuth(e, "com.atproto.space.listRecords")
		if err != nil {
			return nil, err
		}
		limit, cursor, excludeValues := p.query.Int("limit"), p.query.String("cursor"), p.query.Bool("excludeValues")
		if cursor != "" && !validAtURI(cursor) {
			return nil, errInvalid("InvalidCursor", "Malformed cursor")
		}
		rows, err := s.spaceStore(nil, p.repo).listRecords(p.ref.String(), limit, cursor, p.query.String("collection"), excludeValues)
		if err != nil {
			return nil, err
		}
		recs := make([]map[string]any, 0, len(rows))
		for _, r := range rows {
			out := map[string]any{"collection": r.Collection, "rkey": r.Rkey, "cid": r.Cid}
			if !excludeValues {
				v, err := decodeSpaceValue(r.Value)
				if err != nil {
					// Stored by an older version and refused by the current
					// reader: leave the record out instead of failing the page.
					s.logger.Warn("skipping unreadable space record", "uri", r.Uri, "error", err)
					continue
				}
				out["value"] = v
			}
			recs = append(recs, out)
		}
		res := map[string]any{"records": recs}
		if len(rows) >= limit && len(rows) > 0 {
			res["cursor"] = rows[len(rows)-1].Uri
		}
		return res, nil
	}()
	return writeSpaceResult(e, body, err)
}

func (s *Server) handleSpaceListRepoOps(e echo.Context) error {
	body, err := func() (any, error) {
		p, err := s.spaceReadAuth(e, "com.atproto.space.listRepoOps")
		if err != nil {
			return nil, err
		}
		limit, excludeValues := p.query.Int("limit"), p.query.Bool("excludeValues")
		mac, err := s.spaceMacRequest(e, p, space.CommitMacProfile)
		if err != nil {
			return nil, err
		}
		var cursorRev string
		var cursorIdx int
		hasCursor := false
		if c := p.query.String("cursor"); c != "" {
			rev, idxStr, _ := strings.Cut(c, "/")
			if _, err := fmt.Sscanf(idxStr, "%d", &cursorIdx); err != nil {
				return nil, errInvalid("InvalidCursor", "Malformed cursor")
			}
			cursorRev, hasCursor = rev, true
		}
		st := s.spaceStore(nil, p.repo)
		ops, err := st.listRepoOps(p.ref.String(), limit, p.query.String("since"), cursorRev, cursorIdx, hasCursor, excludeValues)
		if err != nil {
			return nil, err
		}
		state, err := st.getRepoState(p.ref.String())
		if err != nil {
			return nil, err
		}
		commit, err := buildCommit(p.ref, p.repo, state)
		if err != nil {
			return nil, err
		}
		if commit == nil {
			return nil, errInvalid("RepoNotFound", "Could not find repo for space: %s", p.ref)
		}
		out := make([]map[string]any, 0, len(ops))
		for _, op := range ops {
			m := map[string]any{"rev": op.Rev, "collection": op.Collection, "rkey": op.Rkey, "cid": op.Cid, "prev": op.Prev}
			if op.Value != nil {
				v, err := decodeSpaceValue(op.Value)
				if err != nil {
					// Keep the op so the rev sequence stays whole; only its
					// unreadable value (from an older version) is left out.
					s.logger.Warn("omitting unreadable space oplog value", "space", p.ref.String(), "rev", op.Rev, "error", err)
				} else {
					m["value"] = v
				}
			}
			out = append(out, m)
		}
		// Every page carries the repo's current commit, with a MAC. A full
		// page may not be the last. In the rare event that it happens to end
		// on the last op, it's fine, just an extra request by the client.
		res := map[string]any{"ops": out, "commit": commit}
		if len(ops) == limit {
			last := ops[len(ops)-1]
			res["cursor"] = fmt.Sprintf("%s/%d", last.Rev, last.Idx)
		}
		setCommitMac(e, mac, *commit)
		return res, nil
	}()
	return writeSpaceResult(e, body, err)
}

func (s *Server) handleSpaceGetLatestCommit(e echo.Context) error {
	body, err := func() (any, error) {
		p, err := s.spaceReadAuth(e, "com.atproto.space.getLatestCommit")
		if err != nil {
			return nil, err
		}
		mac, err := s.spaceMacRequest(e, p, space.CommitMacProfile)
		if err != nil {
			return nil, err
		}
		state, err := s.spaceStore(nil, p.repo).getRepoState(p.ref.String())
		if err != nil {
			return nil, err
		}
		commit, err := buildCommit(p.ref, p.repo, state)
		if err != nil {
			return nil, err
		}
		if commit == nil {
			return nil, errInvalid("RepoNotFound", "Could not find repo for space: %s", p.ref)
		}
		setCommitMac(e, mac, *commit)
		return map[string]any{"commit": commit}, nil
	}()
	return writeSpaceResult(e, body, err)
}

func (s *Server) handleSpaceListSpaces(e echo.Context) error {
	body, err := func() (any, error) {
		a, err := accountAuth(e)
		if err != nil {
			return nil, err
		}
		q, err := xrpc.GetParams(e, "com.atproto.space.listSpaces")
		if err != nil {
			return nil, err
		}
		spaceType, authority := q.String("spaceType"), q.String("spaceDid")
		limit, cursor := q.Int("limit"), q.String("cursor")
		if cursor != "" {
			if _, err := space.ParseRef(cursor); err != nil {
				return nil, errInvalid("InvalidCursor", "Malformed cursor")
			}
		}
		// The filters are the target: an unfiltered listing needs a wildcard
		// grant. Only the caller's own spaces are listed, so read_self fits.
		m := scopes.SpaceMatch{Type: spaceType, Authority: authority, Skey: "*", Action: "read_self"}
		if m.Type == "" {
			m.Type = "*"
		}
		if m.Authority == "" {
			m.Authority = "*"
		}
		if err := a.assertSpace(m); err != nil {
			return nil, err
		}
		rows, err := s.spaceStore(nil, a.did).listSpaces(limit, cursor, spaceType, authority)
		if err != nil {
			return nil, err
		}
		spaces := make([]map[string]any, 0, len(rows))
		for _, r := range rows {
			out := map[string]any{"space": r.Uri}
			if r.RepoRev != nil {
				out["repoRev"] = *r.RepoRev
			}
			if r.SetHash != nil {
				h, err := space.LtHashFromState(r.SetHash)
				if err != nil {
					return nil, err
				}
				d := h.Digest()
				out["data"] = space.LexBytes(d[:])
			}
			if r.SpaceRev != nil {
				out["spaceRev"] = *r.SpaceRev
			}
			spaces = append(spaces, out)
		}
		res := map[string]any{"spaces": spaces}
		if len(rows) >= limit && len(rows) > 0 {
			res["cursor"] = rows[len(rows)-1].Uri
		}
		return res, nil
	}()
	return writeSpaceResult(e, body, err)
}

// validAtURI is a loose check of an AT URI used as a cursor, at:// or at:space/.
func validAtURI(s string) bool {
	return (strings.HasPrefix(s, "at://") || strings.HasPrefix(s, space.SpaceURIPrefix)) && !strings.ContainsAny(s, " \t\r\n")
}
