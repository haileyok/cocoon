package server

import (
	"context"
	"fmt"
	"strings"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/password"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/plc"
	"github.com/jcalabro/atmos"
	atcrypto "github.com/jcalabro/atmos/crypto"
)

// agentEmailDomain is the placeholder domain for agent account emails. It is
// reserved for them: no other account may use an address under it.
const agentEmailDomain = "agents.invalid"

// isAgentRepo reports whether an account was created as an agent's: it may
// not change its own identity or email, or create agents itself. It reads the
// Agent column, which only account creation writes; the email used to be the
// marker, but the account could change that.
func isAgentRepo(r *models.Repo) bool {
	return r != nil && r.Agent
}

// isAgentEmail reports whether email is under the domain reserved for agents.
func isAgentEmail(email string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(email)), "@"+agentEmailDomain)
}

// CreateAgentArgs describes an agent account to create.
type CreateAgentArgs struct {
	// Handle for the agent account, e.g. name.agents.example.com.
	Handle string
	// RecoveryKey is a did:key the agent's operator holds offline. It lands
	// FIRST in the genesis PLC operation's rotationKeys, before the PDS's own
	// key, so the agent can't move or keep its identity without the operator.
	RecoveryKey string
	// AlsoKnownAs are extra https URIs for the genesis operation, after the
	// handle, such as https://ident.link/agent-of/<principal DID>.
	AlsoKnownAs []string
	// Principal is the DID of the account creating the agent, if any.
	Principal string
}

// CreateAgentResult reports the created agent account.
type CreateAgentResult struct {
	Did    string
	Handle string
	// Password is the account's random password. The create-agent command
	// never prints it; the createAgent endpoint hands it to the principal
	// who asked, once.
	Password string
}

// CreateAgent creates an account for an automated agent on this PDS,
// mirroring what com.atproto.server.createAccount does: the PLC genesis
// operation (with the recovery key first), the account and an empty repo.
// The email is a placeholder under agents.invalid and the password is random
// and never printed: agents sign in with OAuth. It writes no records; what an
// agent publishes about itself is up to the software that runs it.
func (s *Server) CreateAgent(ctx context.Context, args CreateAgentArgs) (*CreateAgentResult, error) {
	logger := s.logger.With("name", "CreateAgent")

	handle := strings.ToLower(strings.TrimSpace(args.Handle))
	if _, err := atmos.ParseHandle(handle); err != nil {
		return nil, fmt.Errorf("invalid handle: %w", err)
	}

	recovery := strings.TrimSpace(args.RecoveryKey)
	if recovery != "" {
		if _, err := atcrypto.ParsePublicDIDKey(recovery); err != nil {
			return nil, fmt.Errorf("invalid recovery key: %w", err)
		}
	}

	extraAka, err := plc.ValidateExtraAlsoKnownAs(args.AlsoKnownAs)
	if err != nil {
		return nil, err
	}

	unlock, err := s.handleLocks.lock(ctx, handle)
	if err != nil {
		return nil, err
	}
	defer unlock()

	// The handle must be free here, like createAccount.
	if actor, err := s.getActorByHandle(ctx, handle); err == nil && actor.Did != "" {
		return nil, fmt.Errorf("handle not available: %s", handle)
	}
	email := handle + "@" + agentEmailDomain
	if existing, err := s.getRepoByEmail(ctx, email); err == nil && existing.Did != "" {
		return nil, fmt.Errorf("email not available: %s", email)
	}

	// A random password the agent never needs (it signs in via OAuth).
	pw := fmt.Sprintf("%s-%s", helpers.RandomVarchar(12), helpers.RandomVarchar(12))
	hashed, err := password.Hash(pw)
	if err != nil {
		return nil, err
	}

	repo, _, err := s.signUp(ctx, &signup{
		handle:         handle,
		email:          email,
		passwordHash:   hashed,
		recoveryKey:    recovery,
		alsoKnownAs:    extraAka,
		agent:          true,
		agentPrincipal: args.Principal,
	})
	if err != nil {
		logger.Error("error creating agent account", "error", err)
		return nil, err
	}
	return &CreateAgentResult{Did: repo.Did, Handle: handle, Password: pw}, nil
}
