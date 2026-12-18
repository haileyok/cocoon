package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// maxReceivedImports is how many bytes of CARs may be on their way or waiting
// for their turn, for all accounts together. They are in temporary files, and
// those may be in memory. It is a variable so that tests can make it small.
var maxReceivedImports int64 = 1 << 30

// importSpoolMemory is how much of a waiting CAR stays in memory. It is less
// than for an export, as any number of clients may send one.
const importSpoolMemory = 64 << 10

var (
	errInvalidImport   = xrpc.NewError(http.StatusBadRequest, "", "")
	errImportConflict  = xrpc.NewError(http.StatusConflict, "InvalidSwap", "repository changed during import")
	errImportTakenDown = xrpc.NewError(http.StatusBadRequest, "AccountTakedown", "")
	errImportGone      = xrpc.NewError(http.StatusBadRequest, "NotFound", errRepoGone.Error())
	errImportTooLarge  = xrpc.NewError(http.StatusRequestEntityTooLarge, "RequestEntityTooLarge", "imported repo CAR exceeds the 100 MB limit")
	errImportStopped   = xrpc.NewError(http.StatusServiceUnavailable, "ServiceUnavailable", "the server is shutting down, import the repo again later")
	errImportsFull     = xrpc.NewError(http.StatusServiceUnavailable, "TooManyImports", "the server is receiving too many repositories, try again later")
)

// importQueue decides which import may go on. The zero value is ready.
type importQueue struct {
	// accounts, by DID: an account's imports wait here before their bodies are
	// read. Each replaces what the one before it stored.
	accounts keyedLocks
	// turn has one key. An import holds it while its CAR is in memory, which
	// takes a multiple of the CAR's size, and while it is stored: on SQLite two
	// at once would leave other writers no gap between their transactions.
	// It is taken once the body has arrived, because a slow client may take an
	// hour to send it. Only then does net/http notice that a client left, too,
	// and end its wait.
	turn     keyedLocks
	received atomic.Int64

	mu      sync.Mutex
	stopped bool
	cancel  context.CancelFunc // ends what the import with the turn is storing
}

// detach returns a context for an import that goes on without its client. It ends
// when the server stops.
func (q *importQueue) detach(ctx context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.stopped {
		cancel()
	}
	q.cancel = cancel
	return untilStop(ctx), cancel
}

// stop ends the import that is being stored, and lets no other begin.
func (q *importQueue) stop() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.stopped = true
	if q.cancel != nil {
		q.cancel()
	}
}

func (q *importQueue) waitForTurn(ctx context.Context) (func(), error) {
	return q.turn.lock(ctx, "")
}

// receivedCAR is an import's body, spooled.
type receivedCAR struct {
	spool
	queue   *importQueue
	counted int64
}

// receive reads a whole body of at most importRepoMaxBodyBytes. The caller
// closes what it returns.
func (q *importQueue) receive(w http.ResponseWriter, body io.ReadCloser) (*receivedCAR, error) {
	car := &receivedCAR{spool: spool{keep: importSpoolMemory}, queue: q}
	if _, err := io.Copy(car, http.MaxBytesReader(w, body, importRepoMaxBodyBytes)); err != nil {
		car.Close()
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, errImportTooLarge
		}
		return nil, fmt.Errorf("receiving a repository: %w", err)
	}
	return car, nil
}

func (c *receivedCAR) Write(p []byte) (int, error) {
	c.counted += int64(len(p))
	if c.queue.received.Add(int64(len(p))) > maxReceivedImports {
		return 0, errImportsFull
	}
	return c.spool.Write(p)
}

func (c *receivedCAR) Close() {
	c.queue.received.Add(-c.counted)
	c.counted = 0
	c.spool.Close()
}

// importTarget reads the importing account again. A request can wait for long,
// and whatever happened meanwhile is told now, before any work.
func (s *Server) importTarget(ctx context.Context, did string) (*models.RepoActor, error) {
	urepo, err := s.getRepoActorByDid(ctx, did)
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		return nil, errImportGone
	case err != nil:
		return nil, fmt.Errorf("reading the importing account: %w", err)
	case urepo.Repo.TakenDown():
		return nil, errImportTakenDown
	}
	return urepo, nil
}

// sameImportTarget is importTarget, and fails if the repo has changed since was
// read.
func (s *Server) sameImportTarget(ctx context.Context, was *models.RepoActor) (*models.RepoActor, error) {
	urepo, err := s.importTarget(ctx, was.Repo.Did)
	if err == nil && urepo.Rev != was.Rev {
		return nil, errImportConflict
	}
	return urepo, err
}

// refuseImport answers an import whose body may not have been read.
func refuseImport(e echo.Context, err error) error {
	if errors.Is(err, errImportsFull) {
		e.Response().Header().Set("Retry-After", "60")
		e.Response().Header().Add("Access-Control-Expose-Headers", "Retry-After")
	}
	closeAfterAnswer(e)
	return xrpc.Write(e, err)
}
