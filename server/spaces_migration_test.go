package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/models"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"gorm.io/gorm"
)

// The spaces migration, after the reference's spaces-migration at
// bluesky-social/atproto @atproto/pds@0.6.0. These drive one step of the
// publisher at a time, against the PLC stand-in.

type migrationEnv struct {
	s           *Server
	p           *plcTestServer
	rotationKey string
	ctx         context.Context
}

func newMigrationEnv(t *testing.T) *migrationEnv {
	t.Helper()
	s := newTestServer(t)
	p := newPlcTestServer(t)
	c := s.attachPlcClient(t, p)
	rk, err := c.RotationKeyDID()
	if err != nil {
		t.Fatal(err)
	}
	s.config.SpacesMigration = SpacesMigrationConfig{State: spacesMigrationEnabled, PublishInterval: 4500 * time.Millisecond}
	return &migrationEnv{s: s, p: p, rotationKey: rk, ctx: context.Background()}
}

// account creates an account due for publishing, without a KEM key, and
// serves a DID document this PDS can update.
func (m *migrationEnv) account(t *testing.T, handle string) *testAccount {
	t.Helper()
	acct := m.s.createTestAccount(t, handle)
	if err := m.s.db.Exec(m.ctx, "UPDATE repos SET kem_key = NULL WHERE did = ?", nil, acct.Did).Error; err != nil {
		t.Fatal(err)
	}
	if err := m.s.registerSpacesMigration(m.ctx, acct.Did, false); err != nil {
		t.Fatal(err)
	}
	m.serveDoc(acct, map[string]string{"atproto": signingDidKey(t, acct)}, []string{m.rotationKey})
	return acct
}

func (m *migrationEnv) serveDoc(acct *testAccount, methods map[string]string, rotationKeys []string) {
	m.p.log = identity.DidAuditLog{{
		Did: acct.Did, Cid: "bafyprev",
		Operation: identity.DidLogEntry{
			RotationKeys:        rotationKeys,
			VerificationMethods: methods,
			AlsoKnownAs:         []string{"at://" + acct.Handle},
			Services:            map[string]identity.OperationService{"atproto_pds": {Type: "AtprotoPersonalDataServer", Endpoint: m.s.plcClient.PdsEndpoint()}},
		},
	}}
}

// step runs one publisher step, after the start time.
func (m *migrationEnv) step(t *testing.T) (time.Duration, error) {
	t.Helper()
	return m.s.spacesMigrationStep(m.ctx, time.Now().Add(-time.Hour), time.Now())
}

func (m *migrationEnv) row(t *testing.T, did string) models.SpacesMigration {
	t.Helper()
	var row models.SpacesMigration
	if err := m.s.db.Client().Where("did = ?", did).First(&row).Error; err != nil {
		t.Fatal(err)
	}
	return row
}

func signingDidKey(t *testing.T, acct *testAccount) string {
	t.Helper()
	k, err := atcrypto.ParsePrivateK256(acct.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.PublicKey()
	return pub.DIDKey()
}

func TestSpacesMigrationStart(t *testing.T) {
	t.Parallel()
	m := newMigrationEnv(t)
	m.s.config.SpacesMigration.JitterWindow = time.Hour
	a := m.s.createTestAccount(t, "a.pds.test")
	m.s.createTestAccount(t, "b.pds.test")

	now := time.Now()
	start, err := m.s.spacesMigrationStart(m.ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if start.Before(now) || !start.Before(now.Add(time.Hour)) {
		t.Fatalf("start %v is outside the window from %v", start, now)
	}
	var n int64
	m.s.db.Client().Model(&models.SpacesMigration{}).Count(&n)
	if n != 2 || m.row(t, a.Did).NextAttemptAt == nil {
		t.Fatalf("seeded %d rows", n)
	}

	// The start and the seed are kept across restarts.
	m.s.createTestAccount(t, "c.pds.test")
	again, err := m.s.spacesMigrationStart(m.ctx, now.Add(time.Minute))
	if err != nil || !again.Equal(start) {
		t.Fatalf("start moved from %v to %v (%v)", start, again, err)
	}
	m.s.db.Client().Model(&models.SpacesMigration{}).Count(&n)
	if n != 2 {
		t.Fatalf("seeded again: %d rows", n)
	}
}

func TestSpacesMigrationPublishes(t *testing.T) {
	t.Parallel()

	t.Run("stores a key, then publishes it", func(t *testing.T) {
		m := newMigrationEnv(t)
		acct := m.account(t, "ours.pds.test")
		delay, err := m.step(t)
		if err != nil || delay != 4500*time.Millisecond {
			t.Fatalf("step: %v, %v", delay, err)
		}
		kem := kemDidKeyOf(t, m.s, acct.Did)
		if kem == "" || len(m.p.ops) != 1 {
			t.Fatalf("kem %q, ops %d", kem, len(m.p.ops))
		}
		op := m.p.ops[0]
		if op.VerificationMethods["atproto_kem"] != kem || op.VerificationMethods["atproto"] != signingDidKey(t, acct) || op.Prev == nil || *op.Prev != "bafyprev" || op.Sig == "" {
			t.Fatalf("published op %+v", op)
		}
		if row := m.row(t, acct.Did); row.KemPublishedAt == nil || row.UnpublishableReason != nil {
			t.Fatalf("row %+v", row)
		}
		// Nothing else is due.
		if delay, err := m.step(t); err != nil || delay != spacesMigrationPollInterval || len(m.p.ops) != 1 {
			t.Fatalf("idle step: %v, %v, %d ops", delay, err, len(m.p.ops))
		}
	})

	t.Run("records a key the document lists already", func(t *testing.T) {
		// As after a run cut short between publishing and recording it.
		m := newMigrationEnv(t)
		acct := m.s.createTestAccount(t, "done.pds.test")
		kem := kemDidKeyOf(t, m.s, acct.Did)
		if err := m.s.registerSpacesMigration(m.ctx, acct.Did, false); err != nil {
			t.Fatal(err)
		}
		m.serveDoc(acct, map[string]string{"atproto": signingDidKey(t, acct), "atproto_kem": kem}, []string{m.rotationKey})
		if _, err := m.step(t); err != nil {
			t.Fatal(err)
		}
		if len(m.p.ops) != 0 || m.row(t, acct.Did).KemPublishedAt == nil || kemDidKeyOf(t, m.s, acct.Did) != kem {
			t.Fatalf("ops %d, row %+v", len(m.p.ops), m.row(t, acct.Did))
		}
	})

	t.Run("drops the row of a deleted account", func(t *testing.T) {
		m := newMigrationEnv(t)
		if err := m.s.registerSpacesMigration(m.ctx, "did:plc:gone", false); err != nil {
			t.Fatal(err)
		}
		if _, err := m.step(t); err != nil {
			t.Fatal(err)
		}
		var n int64
		m.s.db.Client().Model(&models.SpacesMigration{}).Count(&n)
		if n != 0 {
			t.Fatalf("%d rows", n)
		}
	})
}

func TestSpacesMigrationUnpublishable(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		reason string
		doc    func(m *migrationEnv, acct *testAccount)
	}{
		{unpublishableRotationKey, func(m *migrationEnv, acct *testAccount) {
			m.serveDoc(acct, map[string]string{"atproto": signingDidKey(t, acct)}, []string{"did:key:zQ3shOther"})
		}},
		{unpublishableSigningKey, func(m *migrationEnv, acct *testAccount) {
			// Another PDS's signing key: the account moved away.
			m.serveDoc(acct, map[string]string{"atproto": "did:key:zQ3shtCGgFrAtUwdiHRYzKQqNUNiLNGoXjSaMfZxNhbRvbbRS"}, []string{m.rotationKey})
		}},
		{unpublishableTombstoned, func(m *migrationEnv, acct *testAccount) {
			m.serveDoc(acct, nil, nil)
		}},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			m := newMigrationEnv(t)
			acct := m.account(t, "away.pds.test")
			tc.doc(m, acct)
			if _, err := m.step(t); err != nil {
				t.Fatal(err)
			}
			row := m.row(t, acct.Did)
			if len(m.p.ops) != 0 || row.KemPublishedAt != nil || row.UnpublishableReason == nil || *row.UnpublishableReason != tc.reason {
				t.Fatalf("ops %d, row %+v", len(m.p.ops), row)
			}
			// The account still gets a key, to publish itself.
			if kemDidKeyOf(t, m.s, acct.Did) == "" {
				t.Fatal("no key stored")
			}
		})
	}
}

func TestSpacesMigrationParksDeactivatedAccounts(t *testing.T) {
	t.Parallel()
	m := newMigrationEnv(t)
	acct := m.account(t, "asleep.pds.test")
	if err := m.s.db.Exec(m.ctx, "UPDATE repos SET deactivated = ? WHERE did = ?", nil, true, acct.Did).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := m.step(t); err != nil {
		t.Fatal(err)
	}
	if row := m.row(t, acct.Did); len(m.p.ops) != 0 || row.NextAttemptAt != nil {
		t.Fatalf("ops %d, row %+v", len(m.p.ops), row)
	}

	// Activation makes it due again.
	if err := m.s.db.Exec(m.ctx, "UPDATE repos SET deactivated = ? WHERE did = ?", nil, false, acct.Did).Error; err != nil {
		t.Fatal(err)
	}
	if err := unparkSpacesMigration(m.ctx, m.s.db, acct.Did); err != nil {
		t.Fatal(err)
	}
	if _, err := m.step(t); err != nil {
		t.Fatal(err)
	}
	if len(m.p.ops) != 1 || m.row(t, acct.Did).KemPublishedAt == nil {
		t.Fatalf("ops %d, row %+v", len(m.p.ops), m.row(t, acct.Did))
	}
}

func TestSpacesMigrationBroughtDid(t *testing.T) {
	t.Parallel()
	m := newMigrationEnv(t)
	acct := m.s.createTestAccount(t, "moved-in.pds.test")
	// Registered while deactivated, as createAccount does with a brought DID.
	if err := m.s.registerSpacesMigration(m.ctx, acct.Did, true); err != nil {
		t.Fatal(err)
	}
	if row := m.row(t, acct.Did); row.NextAttemptAt != nil || row.KemPublishedAt != nil {
		t.Fatalf("row %+v", row)
	}
	if err := unparkSpacesMigration(m.ctx, m.s.db, acct.Did); err != nil {
		t.Fatal(err)
	}
	if m.row(t, acct.Did).NextAttemptAt == nil {
		t.Fatal("not due after activation")
	}
}

func TestSpacesMigrationFailures(t *testing.T) {
	t.Parallel()

	t.Run("backs off the whole publisher when PLC pushes back", func(t *testing.T) {
		for _, push := range []func(p *plcTestServer){
			func(p *plcTestServer) { p.status = http.StatusTooManyRequests },
			func(p *plcTestServer) { p.readStatus = http.StatusServiceUnavailable },
		} {
			m := newMigrationEnv(t)
			acct := m.account(t, "busy.pds.test")
			push(m.p)
			if _, err := m.step(t); !isPlcPushback(err) {
				t.Fatalf("want a pushback, got %v", err)
			}
			// The account isn't charged for it.
			if row := m.row(t, acct.Did); row.Attempts != 0 || row.KemPublishedAt != nil {
				t.Fatalf("row %+v", row)
			}
		}
	})

	t.Run("retries a failed account later", func(t *testing.T) {
		m := newMigrationEnv(t)
		acct := m.account(t, "retry.pds.test")
		m.p.status = http.StatusBadRequest
		before := time.Now()
		if _, err := m.step(t); err != nil {
			t.Fatal(err)
		}
		row := m.row(t, acct.Did)
		if row.Attempts != 1 || row.LastError == nil || row.NextAttemptAt == nil || row.NextAttemptAt.Before(before.Add(time.Minute)) {
			t.Fatalf("row %+v", row)
		}
		// The key is stored before publishing, and kept for the retry.
		kem := kemDidKeyOf(t, m.s, acct.Did)
		if kem == "" {
			t.Fatal("no key stored")
		}
		m.p.status = http.StatusOK
		if err := m.s.db.Client().Model(&models.SpacesMigration{}).Where("did = ?", acct.Did).Update("next_attempt_at", time.Now()).Error; err != nil {
			t.Fatal(err)
		}
		if _, err := m.step(t); err != nil {
			t.Fatal(err)
		}
		if len(m.p.ops) != 2 || m.p.ops[1].VerificationMethods["atproto_kem"] != kem || m.row(t, acct.Did).KemPublishedAt == nil {
			t.Fatalf("ops %+v, row %+v", m.p.ops, m.row(t, acct.Did))
		}
	})
}

func TestSpacesMigrationPriority(t *testing.T) {
	t.Parallel()
	m := newMigrationEnv(t)
	acct := m.account(t, "eager.pds.test")
	startAt := time.Now().Add(time.Hour)

	// Before the start, only prioritized accounts are published.
	if _, err := m.s.spacesMigrationStep(m.ctx, startAt, time.Now()); err != nil {
		t.Fatal(err)
	}
	if len(m.p.ops) != 0 {
		t.Fatal("published before the start")
	}
	if err := m.s.bumpSpacesMigration(m.ctx, acct.Did); err != nil {
		t.Fatal(err)
	}
	delay, err := m.s.spacesMigrationStep(m.ctx, startAt, time.Now())
	if err != nil || delay != 0 || len(m.p.ops) != 1 {
		t.Fatalf("delay %v, err %v, ops %d", delay, err, len(m.p.ops))
	}

	if !grantsSpaceAccess("atproto space:" + testSpaceType + "?authority=did:plc:abc") {
		t.Fatal("a space: permission grants space access")
	}
	if grantsSpaceAccess("atproto transition:generic") {
		t.Fatal("transition:generic grants no space access")
	}
}

func TestSpacesMigrationHealth(t *testing.T) {
	t.Parallel()
	m := newMigrationEnv(t)
	m.account(t, "pending.pds.test")
	m.s.createTestAccount(t, "settled.pds.test")

	health := func() map[string]any {
		c, rec := newRequestContext(http.MethodGet, "/xrpc/_health", "", nil)
		if err := m.s.handleHealth(c); err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	sum, _ := health()["spacesMigration"].(map[string]any)
	if sum["total"] != float64(2) || sum["keysPublished"] != float64(1) || sum["storesMigrated"] != float64(2) {
		t.Fatalf("summary %v", sum)
	}

	m.s.config.SpacesMigration.State = spacesMigrationComplete
	if _, ok := health()["spacesMigration"]; ok {
		t.Fatal("summary reported once complete")
	}
}

// TestHealthCountsAreKept: many who ask at once cost one count, the numbers
// don't get older than healthCountsAge, and a failed count isn't kept.
func TestHealthCountsAreKept(t *testing.T) {
	m := newMigrationEnv(t)
	m.account(t, "first.pds.test")
	var counts atomic.Int64
	fail := false
	broken := errors.New("broken")
	if err := watched(m.s.db.Client()).Callback().Query().Before("gorm:query").Register("test:health", func(tx *gorm.DB) {
		if _, ok := tx.Statement.Model.(*models.Repo); !ok {
			return
		}
		counts.Add(1)
		if fail {
			tx.AddError(broken)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = watched(m.s.db.Client()).Callback().Query().Remove("test:health") })
	total := func() any {
		c, rec := newRequestContext(http.MethodGet, "/xrpc/_health", "", nil)
		if err := m.s.handleHealth(c); err != nil {
			t.Error(err)
		}
		var out struct{ SpacesMigration map[string]any }
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
			t.Error(rec.Code, err)
		}
		return out.SpacesMigration["total"]
	}

	counts.Store(0)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if got := total(); got != float64(1) {
				t.Errorf("total %v, want 1", got)
			}
		})
	}
	wg.Wait()
	if n := counts.Load(); n != 1 {
		t.Errorf("counted %d times for 20 requests, want once", n)
	}

	m.account(t, "second.pds.test")
	m.s.healthCounts.at = m.s.healthCounts.at.Add(-healthCountsAge)
	fail = true
	if got := total(); got != nil {
		t.Errorf("total %v after a failed count, want none", got)
	}
	fail = false
	if got := total(); got != float64(2) {
		t.Errorf("total %v once counting works again, want 2", got)
	}
}

// _health answers while the accounts are still being counted, and that goes on without
// it: after a start on a slow disk no request might last long enough.
func TestHealthDoesNotWaitForCounts(t *testing.T) {
	t.Parallel()
	m := newMigrationEnv(t)
	m.account(t, "first.pds.test")
	var counts atomic.Int64
	release := make(chan struct{})
	if err := watched(m.s.db.Client()).Callback().Query().Before("gorm:query").Register("test:slow", func(tx *gorm.DB) {
		if _, ok := tx.Statement.Model.(*models.Repo); ok {
			counts.Add(1)
			<-release
		}
	}); err != nil {
		t.Fatal(err)
	}
	health := func(ctx context.Context) (map[string]any, time.Duration) {
		c, rec := newRequestContext(http.MethodGet, "/xrpc/_health", "", nil)
		c.SetRequest(c.Request().WithContext(ctx))
		start := time.Now()
		if err := m.s.handleHealth(c); err != nil || rec.Code != http.StatusOK {
			t.Error(rec.Code, err)
		}
		var out struct {
			Version         string
			SpacesMigration map[string]any
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Version == "" {
			t.Errorf("%s: %v", rec.Body, err)
		}
		return out.SpacesMigration, time.Since(start)
	}

	gone, cancel := context.WithCancel(t.Context())
	cancel()
	health(gone)
	got, took := health(t.Context())
	if len(got) != 1 || got["publisher"] == nil || took < healthCountsWait || took > healthCountsWait+5*time.Second {
		t.Errorf("%v after %v while the accounts are counted", got, took)
	}
	close(release)
	if got, _ := health(t.Context()); got["total"] != float64(1) || got["publisher"] == nil {
		t.Errorf("%v once they are", got)
	}
	if n := counts.Load(); n != 1 {
		t.Errorf("counted %d times", n)
	}
}

func TestReserveKemKey(t *testing.T) {
	t.Parallel()
	s := newTestServer(t)
	reserve := func(body string) string {
		t.Helper()
		c, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.reserveKemKey", body, nil)
		if err := s.handleServerReserveKemKey(c); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("reserve: %v %d %s", err, rec.Code, rec.Body)
		}
		var out ServerReserveKemKeyResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.KemKey
	}
	did := "did:plc:movingin"
	key := reserve(`{"did":"` + did + `"}`)
	pub, err := atcrypto.ParsePublicDIDKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pub.(*atcrypto.P256PublicKey); !ok {
		t.Fatalf("not a P-256 key: %s", key)
	}
	if again := reserve(`{"did":"` + did + `"}`); again != key {
		t.Fatalf("reserved %s, then %s", key, again)
	}
	if other := reserve(`{}`); other == key || other == "" {
		t.Fatalf("a reservation without a DID got %q", other)
	}
	for _, by := range []string{did, key} {
		if got, err := s.getReservedKemKey(context.Background(), by); err != nil || got == nil || got.KeyDid != key {
			t.Fatalf("by %s: %+v, %v", by, got, err)
		}
	}
}

func TestSpacesMigrationActivationCheck(t *testing.T) {
	t.Parallel()
	m := newMigrationEnv(t)
	acct := m.s.createTestAccount(t, "check.pds.test")
	required := m.s.requiredCreds(t, acct)
	repo := mustRepoActor(t, m.s, acct.Did)
	serve := func(withKem bool) {
		methods := map[string]string{"atproto": required.VerificationMethods["atproto"]}
		if withKem {
			methods["atproto_kem"] = required.VerificationMethods["atproto_kem"]
		}
		m.p.log = identity.DidAuditLog{{Did: acct.Did, Operation: identity.DidLogEntry{
			RotationKeys: required.RotationKeys, VerificationMethods: methods,
			AlsoKnownAs: required.AlsoKnownAs, Services: map[string]identity.OperationService(required.Services),
		}}}
	}

	// Until the migration is complete, a key may not be published yet.
	serve(false)
	if !m.s.validAccountDID(m.ctx, repo) {
		t.Fatal("refused a document without the key before the migration is complete")
	}
	m.s.config.SpacesMigration.State = spacesMigrationComplete
	if m.s.validAccountDID(m.ctx, repo) {
		t.Fatal("accepted a document without the key once complete")
	}
	serve(true)
	if !m.s.validAccountDID(m.ctx, repo) {
		t.Fatal("refused a document with the key")
	}
}
