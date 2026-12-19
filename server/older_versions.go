package server

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/haileyok/cocoon/models"
	"gorm.io/gorm"
)

// Unfinished is work that an older version doesn't know of, so that it must not be started
// on the same database before this one has done it:
//
//   - An import that was cut off: until settleImport has gone back, records can be a mix of
//     the old repo's and the imported one's, and an older version serves that.
//   - A deleted account whose rows are not all gone. An older version removes those that it
//     knows of. The past events may be left, which it removes as well: but if the DID has an
//     account again, it replays them.
//   - Blocks in recent_blocks, where an older version doesn't look for them.
//
// This version does all of it in the background after each start. It says in the log when
// what was left at the start is done, and again at its stop if there is something then:
// imports and deletions can begin at any time between the two.
type Unfinished struct {
	Imports   []string // DIDs
	Deletions []string // DIDs
	Blocks    bool
}

func (u Unfinished) any() bool { return len(u.Imports) > 0 || len(u.Deletions) > 0 || u.Blocks }

// ReadUnfinished returns what is unfinished in a database that a server has stopped using,
// of whatever version.
func ReadUnfinished(ctx context.Context, gdb *gorm.DB) (Unfinished, error) {
	return readUnfinished(ctx, gdb, func(model any) bool {
		m := gdb.Migrator()
		if _, ok := model.(*models.AccountDeletion); ok && m.HasTable(model) {
			return m.HasColumn(model, "EventsOnly") // or no version but older ones has used it
		}
		return m.HasTable(model)
	})
}

func readUnfinished(ctx context.Context, gdb *gorm.DB, hasTable func(model any) bool) (u Unfinished, err error) {
	var parts []string
	for _, t := range []struct {
		model any
		query string
	}{
		{&models.UnfinishedImport{}, "SELECT 'import' AS work, did FROM unfinished_imports"},
		{&models.AccountDeletion{}, "SELECT 'deletion' AS work, did FROM account_deletions d WHERE NOT events_only OR EXISTS (SELECT 1 FROM repos r WHERE r.did = d.did)"},
		{&models.RecentBlocks{}, "SELECT 'blocks' AS work, did FROM (SELECT did FROM recent_blocks LIMIT 1) one"},
	} {
		if hasTable(t.model) {
			parts = append(parts, t.query)
		}
	}
	if len(parts) == 0 {
		return u, nil
	}
	var rows []struct{ Work, Did string }
	if err := gdb.WithContext(ctx).Raw(strings.Join(parts, " UNION ALL ")).Scan(&rows).Error; err != nil {
		return u, err
	}
	for _, row := range rows {
		switch row.Work {
		case "import":
			u.Imports = append(u.Imports, row.Did)
		case "deletion":
			u.Deletions = append(u.Deletions, row.Did)
		case "blocks":
			u.Blocks = true
		}
	}
	return u, nil
}

// olderVersions keeps what was unfinished at the start until the log has said that it is
// done.
type olderVersions struct {
	mu   sync.Mutex
	left map[string]bool // DIDs; nil before noteUnfinished and once the log has said it
}

func (s *Server) readUnfinished(ctx context.Context) (Unfinished, error) {
	u, err := readUnfinished(ctx, s.db.Client(), func(any) bool { return true })
	if s.noRecentBlocks.Load() {
		u.Blocks = false // the rows that are left belong to nobody
	}
	return u, err
}

// noteUnfinished is called before the server takes requests, which can begin more.
func (s *Server) noteUnfinished(ctx context.Context) error {
	u, err := s.readUnfinished(ctx)
	if err != nil {
		return err
	}
	left := map[string]bool{}
	for _, did := range append(u.Imports, u.Deletions...) {
		left[did] = true
	}
	s.olderVersions.mu.Lock()
	defer s.olderVersions.mu.Unlock()
	s.olderVersions.left = left
	return nil
}

// sayWhenDone is called after each job that finishes such work. After the last one it says
// once that any version can be started.
func (s *Server) sayWhenDone(ctx context.Context) {
	o := &s.olderVersions
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.left == nil || !s.noRecentBlocks.Load() {
		return
	}
	u, err := s.readUnfinished(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.logger.Error("could not find out whether an older version can be started; will try again", "error", err)
		}
		return
	}
	for _, did := range append(u.Imports, u.Deletions...) {
		if o.left[did] {
			return
		}
	}
	o.left = nil
	s.logger.Info("Any version can be started now, unless the log says otherwise when this one stops")
}

// sayAtStop says that no older version can be started, if that is so. Nothing changes the
// database any more, so this holds until the next start.
func (s *Server) sayAtStop() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	const what = "don't start an older version now: this one has something to finish that older ones don't know of. Start it again first, and wait until its log says when any version can be started"
	if u, err := s.readUnfinished(ctx); err != nil {
		s.logger.Warn(what, "error", err)
	} else if u.any() {
		s.logger.Warn(what, "unfinished_imports", len(u.Imports), "deleted_accounts", len(u.Deletions), "last_blocks", u.Blocks)
	}
}
