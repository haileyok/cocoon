package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/jcalabro/atmos/cbor"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/sqlite_blockstore"
	"github.com/jcalabro/atmos"
	"gorm.io/gorm"
)

// readLocalLexicon classifies hosting by the account database, never the PDS
// endpoint hostname. Only an absent account permits network fallback. Inactive
// accounts fail closed, like this PDS's unauthenticated repository reads.
//
// Read the durable record index and current committed MST from one snapshot;
// PostgreSQL's default READ COMMITTED can lose old blocks between queries
// when a concurrent write commits. Do not use RepoMan's mutable/staged cache
// or trust an orphan index entry.
// The resolver applies bounded CBOR and document validation to the result.
func (s *Server) readLocalLexicon(ctx context.Context, did atmos.DID, nsid atmos.NSID) ([]byte, bool, error) {
	hosted := false
	record, err := readRepo(ctx, s, did.String(), func() (record []byte, err error) {
		record, hosted, err = s.readLocalLexiconNow(ctx, did, nsid)
		return record, err
	})
	return record, hosted, err
}

func (s *Server) readLocalLexiconNow(ctx context.Context, did atmos.DID, nsid atmos.NSID) ([]byte, bool, error) {
	var record []byte
	var hosted bool
	err := s.db.Client().WithContext(ctx).Transaction(func(cli *gorm.DB) error {
		tx := db.NewDB(cli)
		var account models.Repo
		if err := tx.First(ctx, &account, "did = ?", did.String()).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}
			return err
		}
		hosted = true
		if !account.Active() || account.TakenDown() {
			return fmt.Errorf("local lexicon repo is unavailable")
		}
		const collection = "com.atproto.lexicon.schema"
		var indexed models.Record
		if err := tx.First(ctx, &indexed, "did = ? AND nsid = ? AND rkey = ? AND "+notTakenDown, did.String(), collection, nsid.String(), did.String(), collection+"/"+nsid.String()).Error; err != nil {
			return fmt.Errorf("local lexicon record: %w", err)
		}
		root, err := cbor.ParseCIDBytes(account.Root)
		if err != nil {
			return fmt.Errorf("local lexicon repo root: %w", err)
		}
		bs := sqlite_blockstore.NewReadOnly(ctx, did.String(), tx)
		commit, err := readRepoCommit(bs, root)
		if err != nil {
			return err
		}
		_, recordCID, err := repocore.PathNodes(bs, commit.Data, collection+"/"+nsid.String())
		if err != nil {
			return err
		}
		if recordCID == nil {
			return fmt.Errorf("local lexicon record not found in repo")
		}
		raw, err := bs.GetBlock(*recordCID)
		if err != nil {
			return err
		}
		if recordCID.String() != indexed.Cid {
			return fmt.Errorf("local lexicon index does not match committed record")
		}
		if actual := cbor.ComputeCID(recordCID.Codec(), raw); !actual.Equal(*recordCID) {
			return fmt.Errorf("local lexicon record does not match committed CID")
		}
		record = raw
		return nil
	}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, hosted, err
	}
	return record, hosted, nil
}
