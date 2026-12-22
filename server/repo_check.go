package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos/cbor"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// uncheckedRepo is a repo whose next write has to read the whole tree: see
// models.Repo.CheckedRev. After an update from a version that didn't check them it
// is every repo. Later it is those that such a version wrote to, that were imported
// or that are new.
const uncheckedRepo = "checked_rev IS DISTINCT FROM rev"

// Those written to last come first, as they are likely to be written to next.
const uncheckedReposQuery = "SELECT did FROM repos WHERE " + uncheckedRepo + " AND rev <> '' ORDER BY rev DESC, did DESC"

// indexUncheckedRepos lets a start without unchecked repos read nothing for the
// others. PostgreSQL goes through the table instead: an index on a column that each
// commit changes would keep those updates from being made in place (HOT). The
// index says IS NOT, which is the same: SQLite before 3.39 can't open a database
// whose schema says IS DISTINCT FROM.
func indexUncheckedRepos(gdb *gorm.DB, logger *slog.Logger) error {
	if gdb.Name() != "sqlite" || gdb.Migrator().HasIndex(&models.Repo{}, "idx_repos_unchecked") {
		return nil
	}
	var some []string
	if err := gdb.Model(&models.Repo{}).Limit(1).Pluck("did", &some).Error; err != nil {
		return err
	}
	if len(some) > 0 {
		logger.Info("listing the repos that are unchecked; this happens once and can take minutes on a slow disk")
	}
	return gdb.Exec("CREATE INDEX IF NOT EXISTS idx_repos_unchecked ON repos (rev, did) WHERE checked_rev IS NOT rev").Error
}

// The check takes a twentieth of the time. All that it reads goes through the page cache
// and drives out what requests need. The pause has a limit because a large repo on a
// slow disk can take minutes. If nobody else uses the disk, and that can be seen, the
// check takes half of the time.
const (
	checkPause    = 19 // times as long as the repo took
	maxCheckPause = time.Minute
	idleAfter     = 5 * time.Second // of pauses in which nobody used the disk
	checkLook     = time.Second     // how often a long pause looks for that
)

// checkPauses knows how long the check has to pause.
type checkPauses struct {
	disk  func() (n int64, known bool) // see processDiskIO
	quiet time.Duration                // for how long nobody has used the disk in the pauses
}

func (s *Server) newCheckPauses() *checkPauses {
	// With PostgreSQL another process reads and writes, maybe on another machine.
	if s.db.Client().Name() != "sqlite" || !seesDiskReads(filepath.Dir(s.dbName)) {
		return &checkPauses{disk: func() (int64, bool) { return 0, false }}
	}
	return &checkPauses{disk: processDiskIO}
}

// after pauses after work. The check itself does nothing meanwhile, so whatever the
// process reads and writes then is for others. That includes a checkpoint of what the
// check has stored, after which the pauses are long again for a while.
func (p *checkPauses) after(ctx context.Context, work time.Duration) error {
	short, long := min(work, maxCheckPause), min(checkPause*work, maxCheckPause)
	start := time.Now()
	before, _ := p.disk()
	for waited := time.Duration(0); waited < long && (waited < short || p.quiet < idleAfter); {
		until := min(long, waited+idleAfter-p.quiet)
		if waited < short {
			until = short
		}
		select {
		case <-time.After(min(until-waited, checkLook)):
		case <-ctx.Done():
			return ctx.Err()
		}
		n, known := p.disk()
		now := time.Since(start)
		if known && n == before {
			p.quiet += now - waited
		} else {
			before, p.quiet = n, 0
		}
		waited = now
	}
	return nil
}

// checkReposRoutine checks the repos that are unchecked now, once, so that no write
// has to.
func (s *Server) checkReposRoutine(ctx context.Context) {
	if err := s.checkRepos(ctx); err != nil && ctx.Err() == nil {
		s.logger.Error("checking the repos stopped; their next writes or the next start check the others", "error", err)
	}
}

func (s *Server) checkRepos(ctx context.Context) error {
	// The check logs its errors itself. gorm would also log each query that a stop
	// interrupts, or that takes long on a slow disk.
	quiet := NewRepoMan(s)
	quiet.db = db.NewDB(s.db.Client().Session(&gorm.Session{Logger: gormlogger.Discard}))
	var dids []string
	if err := quiet.db.Raw(ctx, uncheckedReposQuery, nil).Scan(&dids).Error; err != nil || len(dids) == 0 {
		return err
	}
	s.logger.Info("checking repos in the background, or their next writes would have to", "repos", len(dids))
	began, left, pauses := time.Now(), 0, s.newCheckPauses()
	for _, did := range dids {
		start := time.Now()
		ok, err := quiet.checkRepo(ctx, did)
		if err != nil {
			return fmt.Errorf("%s: %w", did, err)
		}
		if !ok {
			left++
		}
		if err := pauses.after(ctx, time.Since(start)); err != nil {
			return err
		}
	}
	s.logger.Info("checked the repos", "repos", len(dids)-left, "leftToTheirNextWrites", left, "duration", time.Since(began).Round(time.Millisecond).String())
	return nil
}

// checkRepo checks a whole repo, unless a write has done so since it was listed. ok
// is false if that is left to its next write: if the repo is damaged, or if it needs
// a repair, which relays have to hear about. The error is the database's.
//
// It reads without the repo's write lock, so nobody waits for it. Blocks are named
// by their content, so what it reads is the tree of the head it saw, or nothing.
// Blocks of the current tree are deleted only in the transaction that moves the
// head, or by an import, which readRepo waits for. So if one is missing and the head
// is where it was, it is lost.
func (rm *RepoMan) checkRepo(ctx context.Context, did string) (ok bool, err error) {
	head := func() (repo models.Repo, err error) {
		err = rm.db.Raw(ctx, "SELECT did, rev, root, checked_rev FROM repos WHERE did = ?", nil, did).Scan(&repo).Error
		return repo, err
	}
	// Then openWhole needn't know the row.
	if unlock, err := rm.s.waitForRepoWrite(ctx, did); err != nil {
		return false, err
	} else if err = func() error { defer unlock(); return rm.s.unpackRecentBlocks(ctx, rm.db, did) }(); err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		rm.s.logger.Error("a repo can't be read, so writes to it will fail", "did", did, "error", err)
		return false, nil
	}
	var repo models.Repo
	w, err := readRepo(ctx, rm.s, did, func() (*repoWrite, error) {
		var err error
		if repo, err = head(); err != nil || repo.CheckedRev == repo.Rev { // or deleted: both are ""
			return nil, err
		}
		root, err := cbor.ParseCIDBytes(repo.Root)
		if err != nil {
			return nil, err
		}
		return rm.openWhole(ctx, repo, root)
	})
	switch {
	case needsRepair(err) || errors.Is(err, errRepoUnsettled):
		return false, nil
	case ctx.Err() != nil:
		return false, ctx.Err()
	case err != nil:
		now, headErr := head()
		if headErr != nil {
			return false, headErr
		}
		if moved := now.Rev != repo.Rev || !bytes.Equal(now.Root, repo.Root); moved {
			return true, nil
		}
		rm.s.logger.Error("a repo can't be read, so writes to it will fail", "did", did, "rev", repo.Rev, "error", err)
		return false, nil
	case w == nil:
		return true, nil
	}
	// saveCheck does nothing if the head has moved. The lock is for PostgreSQL:
	// a write locks the same rows in another order.
	unlock, err := rm.s.waitForRepoWrite(ctx, did)
	if err != nil {
		return false, err
	}
	defer unlock()
	return true, rm.saveCheck(ctx, did, w)
}
