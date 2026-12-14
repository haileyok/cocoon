package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/labstack/echo/v4"
)

// An agent is marked by a column only creation writes. Its email used to be
// the marker, and changing the email freed the account from the agent rules.
func TestAgentMarkerSurvivesEmailChange(t *testing.T) {
	s := newTestServer(t)
	s.attachPlcClient(t, newPlcTestServer(t))
	s.evtman = s.newTestEvtman(t)
	s.repoman = NewRepoMan(s)
	s.config.Did = "did:web:" + testHostname
	s.config.Hostname = testHostname
	ctx := context.Background()
	principal := s.createTestAccount(t, "principal."+testHostname)
	s.seedGenesisRepo(t, principal.Did, principal.SigningKey)
	s.config.AgentPrincipals = []string{principal.Did}

	c, rec := newRequestContext(http.MethodPost, "/xrpc/"+createAgentNSID, "{}", nil)
	c.Set("repo", mustRepoActor(t, s, principal.Did))
	c.Set("credentialKind", credentialLegacyAccess)
	if err := s.handleCreateAgentXrpc(c); err != nil || rec.Code != 200 {
		t.Fatalf("createAgent: %v %d %s", err, rec.Code, rec.Body.String())
	}
	var out createAgentOutput
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	agent := mustRepoActor(t, s, out.Did)
	if !agent.Repo.Agent || agent.Repo.AgentPrincipal == nil || *agent.Repo.AgentPrincipal != principal.Did {
		t.Errorf("agent=%v principal=%v, want true and %s", agent.Repo.Agent, agent.Repo.AgentPrincipal, principal.Did)
	}

	// However its email came to change, it is still an agent.
	if err := s.db.Exec(ctx, "UPDATE repos SET email = ? WHERE did = ?", nil, "agent-owned@example.com", agent.Repo.Did).Error; err != nil {
		t.Fatal(err)
	}
	agent = mustRepoActor(t, s, out.Did)
	reaches := func(nsid string) bool {
		c, _ := newRequestContext(http.MethodPost, "/xrpc/"+nsid, "{}", nil)
		c.Set("repo", agent)
		c.Set("credentialKind", credentialLegacyAccess)
		ran := false
		_ = s.authorizeEndpoint(c, func(echo.Context) error { ran = true; return nil })
		return ran
	}
	for _, nsid := range []string{
		"com.atproto.identity.updateHandle",
		"com.atproto.identity.signPlcOperation",
		"com.atproto.server.requestEmailUpdate",
		"com.atproto.server.updateEmail",
	} {
		if reaches(nsid) {
			t.Errorf("the agent reached %s", nsid)
		}
	}
	c, rec = newRequestContext(http.MethodPost, "/xrpc/"+createAgentNSID, "{}", nil)
	c.Set("repo", agent)
	c.Set("credentialKind", credentialLegacyAccess)
	if err := s.handleCreateAgentXrpc(c); err != nil || rec.Code != 403 {
		t.Errorf("the agent created an agent: %v %d", err, rec.Code)
	}

	// Other accounts are unaffected.
	other := mustRepoActor(t, s, principal.Did)
	for _, nsid := range []string{"com.atproto.server.requestEmailUpdate", "com.atproto.identity.updateHandle"} {
		c, _ := newRequestContext(http.MethodPost, "/xrpc/"+nsid, "{}", nil)
		c.Set("repo", other)
		c.Set("credentialKind", credentialLegacyAccess)
		ran := false
		_ = s.authorizeEndpoint(c, func(echo.Context) error { ran = true; return nil })
		if !ran {
			t.Errorf("an ordinary account was refused %s", nsid)
		}
	}
}

// Agents created before the column existed are marked by their email.
func TestMarkAgentRepos(t *testing.T) {
	s := newTestServer(t)
	ctx := context.Background()
	old := s.createTestAccount(t, "a-old."+testHostname)
	if err := s.db.Exec(ctx, "UPDATE repos SET email = ?, agent = ? WHERE did = ?", nil, "A-Old."+testHostname+"@Agents.Invalid", false, old.Did).Error; err != nil {
		t.Fatal(err)
	}
	human := s.createTestAccount(t, "human."+testHostname)
	for range 2 {
		if err := markAgentRepos(s.db.Client()); err != nil {
			t.Fatal(err)
		}
	}
	if !mustRepoActor(t, s, old.Did).Repo.Agent {
		t.Error("an existing agent wasn't marked")
	}
	if mustRepoActor(t, s, human.Did).Repo.Agent {
		t.Error("an ordinary account was marked")
	}
}

// The agent email domain is reserved: an ordinary account can't take an
// address a future agent would be given.
func TestAgentEmailDomainIsReserved(t *testing.T) {
	s := newTestServer(t)
	s.attachPlcClient(t, newPlcTestServer(t))
	if _, code, body := createAccountWithRecoveryKey(t, s, map[string]any{
		"handle": "human.pds.test", "email": "bot.pds.test@AGENTS.invalid", "password": "correct-horse-battery-staple",
	}); code != http.StatusBadRequest {
		t.Fatalf("createAccount with an agent email: %d %s", code, body)
	}

	human := s.createTestAccount(t, "human2.pds.test")
	c, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.updateEmail", `{"email":"bot.pds.test@agents.invalid"}`, nil)
	c.Set("repo", mustRepoActor(t, s, human.Did))
	c.Set("credentialKind", credentialLegacyAccess)
	if err := s.handleServerUpdateEmail(c); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("updateEmail to an agent email: %d %s", rec.Code, rec.Body.String())
	}
	if r := mustRepoActor(t, s, human.Did); r.Repo.Email == "bot.pds.test@agents.invalid" || r.Repo.Agent {
		t.Fatalf("email %q agent %v", r.Repo.Email, r.Repo.Agent)
	}
}
