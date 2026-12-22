package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/plc"
	atcrypto "github.com/jcalabro/atmos/crypto"
)

// signedUp returns a world with one account in it, and its access token.
func signedUp(t *testing.T, mdb *modelDB) (w *signupWorld, did, token string) {
	t.Helper()
	w = newSignupWorld(t, mdb, "new")
	did, failure := w.signUp(t.Context(), nil)
	if failure != "" {
		t.Fatal(failure)
	}
	code, res := w.post(t.Context(), "com.atproto.server.createSession", "", map[string]string{"identifier": did, "password": signupPassword})
	if code != 200 {
		t.Fatalf("signing in: %d %v", code, res)
	}
	return w, did, res["accessJwt"].(string)
}

// eachFault runs a test for every database statement of what it does, on both
// databases. run prepares, calls arm, does it, calls disarm, and checks. It
// returns the statement that failed.
func eachFault(t *testing.T, run func(t *testing.T, mdb *modelDB, at int, mode faultMode) (hit string)) {
	eachBackend(t, func(t *testing.T, backend string) {
		modes := []faultMode{faultError, faultCancel, faultCancelAfter}
		if backend == "postgres" {
			modes = append(modes, faultLostAck)
		}
		for _, mode := range modes {
			t.Run(mode.String(), func(t *testing.T) {
				t.Parallel()
				next := signupDBs(t, backend)
				for at := 0; ; at++ {
					hit := run(t, next(), at, mode)
					if t.Failed() {
						t.Fatalf("with %s at statement %d (%.100s)", mode, at, hit)
					}
					if hit == "" {
						if at < 3 {
							t.Fatalf("only %d statements", at)
						}
						return
					}
				}
			})
		}
	})
}

// TestUpdateHandleIsWhole: the handle changes here only together with the
// #identity event that says so. They were separate, so a failure between them
// left relays and AppViews with the old handle. Updating again repairs what a
// failure after the PLC operation left undone.
func TestUpdateHandleIsWhole(t *testing.T) {
	const newHandle = "renamed.pds.test"
	eachFault(t, func(t *testing.T, mdb *modelDB, at int, mode faultMode) string {
		w, did, token := signedUp(t, mdb)
		defer w.stopRelay()
		state := func() (handle string, events int, inPLC string) {
			var identities []models.EventRecord
			if err := w.s.db.Client().Where("did = ? AND type = ?", did, firehose.TypeIdentity).Order("seq").Find(&identities).Error; err != nil {
				t.Fatal(err)
			}
			last, err := firehose.UnmarshalStored(identities[len(identities)-1].Type, identities[len(identities)-1].Data)
			if err != nil {
				t.Fatal(err)
			}
			if got := mustRepoActor(t, w.s, did).Handle; got != last.RepoIdentity.Handle.Val() {
				t.Errorf("the handle is %s, and was last announced as %s", got, last.RepoIdentity.Handle.Val())
			}
			log := w.plc.logs[did]
			return mustRepoActor(t, w.s, did).Handle, len(identities), log[len(log)-1]["alsoKnownAs"].([]any)[0].(string)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		w.mdb.faults.arm(at, mode, cancel)
		code, res := w.post(ctx, "com.atproto.identity.updateHandle", token, map[string]string{"handle": newHandle})
		_, hit := w.mdb.faults.disarm()
		handle, _, inPLC := state()
		if (code == 200) != (handle == newHandle) && mode != faultLostAck {
			t.Errorf("answered %d %v, and the handle is %s", code, res, handle)
		}
		if mode != faultError && mode != faultLostAck && inPLC == "at://"+newHandle && handle != newHandle {
			t.Error("a client that left stopped its update after PLC had the new handle")
		}
		if code, res := w.post(context.Background(), "com.atproto.identity.updateHandle", token, map[string]string{"handle": newHandle}); code != 200 {
			t.Errorf("updating again: %d %v", code, res)
		}
		if handle, _, inPLC := state(); handle != newHandle || inPLC != "at://"+newHandle {
			t.Errorf("after updating again the handle is %s, and %s in PLC", handle, inPLC)
		}
		return hit
	})
}

// TestUpdateHandleWaitsForASignup: a handle that a signup is publishing is
// refused to an account that asks for it meanwhile, before PLC is told.
func TestUpdateHandleWaitsForASignup(t *testing.T) {
	w, did, token := signedUp(t, signupDBs(t, "sqlite")())
	defer w.stopRelay()
	const contested = "contested.pds.test"
	updated := make(chan string, 1)
	w.plc.onPost = func(store func()) *plcAnswer {
		w.plc.onPost = nil
		go func() {
			code, res := w.post(context.Background(), "com.atproto.identity.updateHandle", token, map[string]string{"handle": contested})
			updated <- fmt.Sprint(code, " ", res["error"], " ", res["message"])
		}()
		time.Sleep(100 * time.Millisecond)
		store()
		return nil
	}
	if _, failure := w.signUp(t.Context(), map[string]any{"handle": contested, "email": "other@test.invalid"}); failure != "" {
		t.Errorf("the signup lost its handle: %s", failure)
	}
	if got := <-updated; got != "400 HandleNotAvailable Handle already taken: "+contested {
		t.Errorf("the update answered %s", got)
	}
	if n := len(w.plc.logs[did]); n != 1 {
		t.Errorf("the other account has %d PLC operations, want only its first", n)
	}
}

// TestDeleteAccountIsWhole: an account goes only together with the #account
// event that says so. The event was stored afterwards, so a failure between
// them left relays and AppViews with an account that no longer existed.
func TestDeleteAccountIsWhole(t *testing.T) {
	eachFault(t, func(t *testing.T, mdb *modelDB, at int, mode faultMode) string {
		w, did, _ := signedUp(t, mdb)
		defer w.stopRelay()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		w.mdb.faults.arm(at, mode, cancel)
		failure := w.s.deleteAccount(ctx, did, nil)
		_, hit := w.mdb.faults.disarm()

		exists, err := w.s.accountExists(context.Background(), did)
		if err != nil {
			t.Fatal(err)
		}
		if exists != (failure != nil) {
			t.Errorf("answered %v, and the account exists: %v", failure, exists)
		}
		types := eventTypesFor(t, w.s, did)
		if announced := types[len(types)-1] == firehose.TypeAccount; announced == exists {
			t.Errorf("the account exists: %v, and its events are %v", exists, types)
		}
		if cancelled := mode == faultCancel || mode == faultCancelAfter; cancelled && countWhere(t, w.s, "account_deletions", "did = ? AND NOT events_only", did) != 0 {
			t.Error("a client that left stopped the clean-up")
		}
		if !exists {
			if types := replayedTypesFor(t, w.s, did); len(types) != 1 {
				t.Errorf("deleted, and a replay has its events %v", types)
			}
			if err := errors.Join(w.s.finishAccountDeletions(context.Background()), w.s.removeDeletedEvents(context.Background())); err != nil {
				t.Fatal(err)
			}
			if types := eventTypesFor(t, w.s, did); len(types) != 1 {
				t.Errorf("after the clean-up its events are %v", types)
			}
		}
		return hit
	})
}

// movedIn is what PLC says of a DID once it names this server.
func (w *signupWorld) movedIn(did string) identity.DidData {
	w.t.Helper()
	acct := mustRepoActor(w.t, w.s, did)
	key, err := atcrypto.ParsePrivateK256(acct.SigningKey)
	if err != nil {
		w.t.Fatal(err)
	}
	creds, err := w.s.plcClient.CreateDidCredentials(key, "", "", acct.Handle)
	if err != nil {
		w.t.Fatal(err)
	}
	return identity.DidData{Did: did, VerificationMethods: creds.VerificationMethods, RotationKeys: creds.RotationKeys, AlsoKnownAs: creds.AlsoKnownAs, Services: creds.Services}
}

// TestActivateAccountIsWhole: an account brought here goes active only together
// with its events and with its KEM key becoming due for publication. The key
// was made due afterwards, so a failure there left it unpublished for good.
func TestActivateAccountIsWhole(t *testing.T) {
	eachFault(t, func(t *testing.T, mdb *modelDB, at int, mode faultMode) string {
		w := newSignupWorld(t, mdb, "brought")
		defer w.stopRelay()
		did, failure := w.signUp(t.Context(), nil)
		if failure != "" {
			t.Fatal(failure)
		}
		waiting := func() bool {
			return countWhere(t, w.s, "spaces_migrations", "did = ? AND next_attempt_at IS NULL", did) == 1
		}
		if mustRepoActor(t, w.s, did).Active() || !waiting() {
			t.Fatal("setup: the account is active already")
		}
		before := len(eventTypesFor(t, w.s, did))
		w.plc.data = map[string]identity.DidData{did: w.movedIn(did)}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		w.mdb.faults.arm(at, mode, cancel)
		failed := w.s.activateAccount(ctx, did)
		_, hit := w.mdb.faults.disarm()

		active := mustRepoActor(t, w.s, did).Active()
		if failed == nil && !active {
			t.Error("reported success without activating")
		}
		if events := eventTypesFor(t, w.s, did)[before:]; len(events) != map[bool]int{false: 0, true: 3}[active] {
			t.Errorf("active: %v, with the events %v", active, events)
		}
		if waiting() == active {
			t.Errorf("active: %v, and its KEM key waits for activation: %v", active, waiting())
		}
		return hit
	})
}

// plcOperation is a valid next operation for an account: it adds a rotation key.
func (w *signupWorld) plcOperation(did string) json.RawMessage {
	w.t.Helper()
	acct := mustRepoActor(w.t, w.s, did)
	last, prev, err := w.s.plcClient.GetLastOp(context.Background(), did)
	if err != nil {
		w.t.Fatal(err)
	}
	op := plc.Operation{
		Type: "plc_operation", VerificationMethods: last.VerificationMethods, RotationKeys: append([]string{sampleUserKey}, last.RotationKeys...),
		AlsoKnownAs: last.AlsoKnownAs, Services: last.Services, Prev: &prev,
	}
	key, err := atcrypto.ParsePrivateK256(acct.SigningKey)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := w.s.plcClient.SignOp(key, &op); err != nil {
		w.t.Fatal(err)
	}
	b, err := json.Marshal(op)
	if err != nil {
		w.t.Fatal(err)
	}
	return b
}

// TestSubmitPlcOperationIsAnnounced: once PLC has an operation, the #identity
// event is stored, or the client is told of a failure and trying again stores
// it. The event's failure used to be ignored, and an operation whose answer
// was lost was never announced.
func TestSubmitPlcOperationIsAnnounced(t *testing.T) {
	setUp := func(t *testing.T, mdb *modelDB) (w *signupWorld, submit func(context.Context) (int, string), announced func() bool) {
		w, did, token := signedUp(t, mdb)
		t.Cleanup(w.stopRelay)
		op := w.plcOperation(did)
		before := len(eventTypesFor(t, w.s, did))
		submit = func(ctx context.Context) (int, string) {
			code, res := w.post(ctx, "com.atproto.identity.submitPlcOperation", token, map[string]any{"operation": op})
			return code, fmt.Sprint(res["error"], ": ", res["message"])
		}
		return w, submit, func() bool { return len(eventTypesFor(t, w.s, did)) > before }
	}
	eachFault(t, func(t *testing.T, mdb *modelDB, at int, mode faultMode) string {
		w, submit, announced := setUp(t, mdb)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		w.mdb.faults.arm(at, mode, cancel)
		code, failure := submit(ctx)
		_, hit := w.mdb.faults.disarm()
		if code == 200 && !announced() {
			t.Error("reported success without announcing it")
		}
		if code != 200 {
			code, failure = submit(context.Background())
			if code != 200 && failure != "InvalidRequest: Operations not correctly ordered" {
				t.Errorf("trying again: %d %s", code, failure)
			}
			if !announced() {
				t.Error("trying again didn't announce it")
			}
		}
		return hit
	})

	w, submit, announced := setUp(t, signupDBs(t, "sqlite")())
	w.plc.onPost = func(store func()) *plcAnswer { store(); return &plcAnswer{lost: true} }
	if code, failure := submit(t.Context()); code != 200 || !announced() {
		t.Errorf("an operation whose answer was lost: %d %s, announced: %v", code, failure, announced())
	}
	w.plc.onPost = nil
	if code, failure := submit(t.Context()); code != 400 || failure != "InvalidRequest: Operations not correctly ordered" {
		t.Errorf("the same operation again: %d %s", code, failure)
	}
}

// TestGetRepoDuringADeletion: a request for the repo that found the account
// just before it was deleted can come upon its blocks while they are being
// removed. It must not send them, or fail, as if they were the repo.
func TestGetRepoDuringADeletion(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		w, did, _ := signedUp(t, signupDBs(t, backend)())
		defer w.stopRelay()
		var car bytes.Buffer
		if err := w.s.writeRepoCAR(t.Context(), &car, did, ""); err != nil || car.Len() == 0 {
			t.Fatalf("before: %d bytes, %v", car.Len(), err)
		}
		if err := w.s.unlinkAccount(t.Context(), did, &models.Repo{}, nil); err != nil {
			t.Fatal(err)
		}
		check := func(what string) {
			t.Helper()
			if countWhere(t, w.s, "blocks", "did = ?", did) == 0 {
				t.Fatalf("%s: no blocks are left", what)
			}
			car.Reset()
			if err := w.s.writeRepoCAR(t.Context(), &car, did, ""); !errors.Is(err, errNoRepoBlocks) || car.Len() != 0 {
				t.Errorf("%s: %d bytes, %v", what, car.Len(), err)
			}
		}
		check("with the commit the newest block")
		if err := w.s.db.Client().Create(&models.Block{Did: did, Cid: []byte("a block"), Rev: "3zzzzzzzzzzzz", Value: []byte("x")}).Error; err != nil {
			t.Fatal(err)
		}
		check("with another block the newest")
	})
}
