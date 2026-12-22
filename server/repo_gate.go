package server

import (
	"context"
	"net/http"
	"sync"

	"github.com/haileyok/cocoon/internal/xrpc"
)

// errRepoUnsettled is the answer about a repo that an import left halfway.
var errRepoUnsettled = xrpc.NewError(http.StatusServiceUnavailable, "RepoUnavailable", "The last import of this repo failed and could not be undone yet. Try again later, or import the repo again.")

// repoGates keep readers from a repo while its rows are a mix of two repos, as
// they are during an import (see import_store.go). Whoever reads an account's
// records, blocks or public_blob_refs without its write lock does so through
// readRepo. The zero value is ready.
type repoGates struct {
	mu    sync.Mutex
	gates map[string]*repoGate // by DID, kept only while in use
}

type repoGate struct {
	users int // readers, and one more from shut to settle
	// shuts counts how often the gate was shut. A reader that finds it open
	// before and after its read can tell by this that it was open in between.
	shuts  int
	opened chan struct{} // closed by settle; nil unless the gate is shut
	broken error         // what readers get instead
}

// readRepo returns what read does, which reads did's repo. It waits for an import
// to end and reads again if one began meanwhile. It holds no database
// connection while it waits. read must not wait for the repo's write lock, which
// an import holds. If it starts something that goes on, it has to have seen
// one row when it returns: that decides which state of the repo it reads.
func readRepo[T any](ctx context.Context, s *Server, did string, read func() (T, error)) (T, error) {
	gate := s.repoGates.use(did)
	defer s.repoGates.drop(did, gate)
	for {
		before, err := s.repoGates.pass(ctx, gate)
		if err != nil {
			var none T
			return none, err
		}
		got, err := read()
		if !s.repoGates.shutSince(gate, before) {
			return got, err
		}
	}
}

// readStoredBlocks is readRepo for whoever sends all blocks that are stored, or those
// that a client names, and not just those that the head needs.
func readStoredBlocks[T any](ctx context.Context, s *Server, did string, read func() (T, error)) (T, error) {
	gate := s.oldBlocks.use(did)
	_, err := s.oldBlocks.pass(ctx, gate)
	s.oldBlocks.drop(did, gate)
	if err != nil {
		var none T
		return none, err
	}
	return readRepo(ctx, s, did, read)
}

// pass waits until gate is open.
func (g *repoGates) pass(ctx context.Context, gate *repoGate) (shuts int, err error) {
	for {
		g.mu.Lock()
		shuts, opened, broken := gate.shuts, gate.opened, gate.broken
		g.mu.Unlock()
		if opened == nil {
			return shuts, broken
		}
		select {
		case <-opened:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
}

func (g *repoGates) shutSince(gate *repoGate, shuts int) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return gate.shuts != shuts
}

// shut makes readers wait until settle is called. The caller holds the repo's
// write lock.
func (g *repoGates) shut(did string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	gate := g.gates[did]
	if gate == nil || gate.opened == nil && gate.broken == nil {
		gate = g.useLocked(did)
	}
	if gate.opened == nil {
		gate.opened = make(chan struct{})
		gate.shuts++
	}
	gate.broken = nil
}

// settle opens the gate, or with an error makes it tell readers that.
func (g *repoGates) settle(did string, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	gate := g.gates[did]
	held := gate != nil && (gate.opened != nil || gate.broken != nil)
	if !held {
		if err == nil {
			return
		}
		gate = g.useLocked(did)
		gate.shuts++
	}
	if gate.opened != nil {
		close(gate.opened)
		gate.opened = nil
	}
	gate.broken = err
	if err == nil {
		g.dropLocked(did, gate)
	}
}

// isShut tells whether a reader would have to wait now, or be refused.
func (g *repoGates) isShut(did string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	gate := g.gates[did]
	return gate != nil && (gate.opened != nil || gate.broken != nil)
}

// broken tells whether the repo was left halfway.
func (g *repoGates) broken(did string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	gate := g.gates[did]
	return gate != nil && gate.broken != nil
}

func (g *repoGates) allBroken() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var dids []string
	for did, gate := range g.gates {
		if gate.broken != nil {
			dids = append(dids, did)
		}
	}
	return dids
}

func (g *repoGates) use(did string) *repoGate {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.useLocked(did)
}

func (g *repoGates) useLocked(did string) *repoGate {
	gate := g.gates[did]
	if gate == nil {
		gate = &repoGate{}
		if g.gates == nil {
			g.gates = map[string]*repoGate{}
		}
		g.gates[did] = gate
	}
	gate.users++
	return gate
}

func (g *repoGates) drop(did string, gate *repoGate) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.dropLocked(did, gate)
}

func (g *repoGates) dropLocked(did string, gate *repoGate) {
	if gate.users--; gate.users == 0 {
		delete(g.gates, did)
	}
}
