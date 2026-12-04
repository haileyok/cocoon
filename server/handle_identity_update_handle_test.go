package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestUpdateHandleRefusesATakenHandle(t *testing.T) {
	s := newTestServer(t)
	p := newPlcTestServer(t)
	s.attachPlcClient(t, p)
	alice := s.createTestAccount(t, "alice."+testHostname)
	bob := s.createTestAccount(t, "bob."+testHostname)

	update := func(handle string) (int, string) {
		e, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.identity.updateHandle", `{"handle":"`+handle+`"}`, nil)
		repo, err := s.getRepoActorByDid(context.Background(), bob.Did)
		if err != nil {
			t.Fatal(err)
		}
		e.Set("repo", repo)
		if err := s.handleIdentityUpdateHandle(e); err != nil {
			t.Fatal(err)
		}
		return rec.Code, rec.Body.String()
	}

	for _, handle := range []string{alice.Handle, strings.ToUpper(alice.Handle)} {
		code, body := update(handle)
		if code != http.StatusBadRequest || !strings.Contains(body, "HandleNotAvailable") {
			t.Fatalf("%s: got %d %s, want 400 HandleNotAvailable", handle, code, body)
		}
	}
	if len(p.ops) != 0 {
		t.Fatalf("a PLC operation was sent for a taken handle: %d", len(p.ops))
	}
	actor, err := s.getActorByHandle(context.Background(), bob.Handle)
	if err != nil || actor.Did != bob.Did {
		t.Fatalf("bob lost his handle: %v %v", actor, err)
	}

	if _, body := update(bob.Handle); strings.Contains(body, "HandleNotAvailable") {
		t.Fatalf("the account's own handle was refused as taken: %s", body)
	}
}
