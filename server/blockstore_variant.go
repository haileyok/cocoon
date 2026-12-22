package server

import (
	"context"

	"github.com/haileyok/cocoon/sqlite_blockstore"
)

type BlockstoreVariant int

const (
	BlockstoreVariantSqlite = iota
)

func MustReturnBlockstoreVariant(maybeBsv string) BlockstoreVariant {
	switch maybeBsv {
	case "sqlite":
		return BlockstoreVariantSqlite
	default:
		panic("invalid blockstore variant provided")
	}
}

func (s *Server) getBlockstore(ctx context.Context, did string) *sqlite_blockstore.SqliteBlockstore {
	switch s.config.BlockstoreVariant {
	case BlockstoreVariantSqlite:
		return sqlite_blockstore.New(ctx, did, s.db)
	default:
		return sqlite_blockstore.New(ctx, did, s.db)
	}
}
