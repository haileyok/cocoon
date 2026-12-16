package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/models"
)

// fillSpaceNotifyWindow records n notifications from iss in one window of l,
// as earlier requests would have.
func fillSpaceNotifyWindow(l *spaceNotifyLimiter, window int, iss string, n int) {
	now := time.Now()
	lim := spaceNotifyLimits[window]
	for range n {
		l.windows[window].take(iss, lim.window, lim.limit, now)
	}
}

// The space notification endpoints take no session, so the reference limits
// each per service-auth issuer: 1500 an hour and 10000 a day
// (notifyRepoUpdate.ts and notifyCredentialsRevoked.ts).
func TestSpaceNotifyRateLimits(t *testing.T) {
	r := newSyncNet(t)
	alice, bob := r.alice, r.bob

	t.Run("notifyCredentialsRevoked counts requests per issuer by the hour", func(t *testing.T) {
		sp := createSpace(t, alice, spaceOpts{members: []*actor{bob}})
		cred := credentialFor(t, bob, r.pds1, sp)
		jtis := []string{authJti(t, cred.credential)}
		limiter := &r.pds2.s.notifyRevokedLimits

		fillSpaceNotifyWindow(limiter, 0, alice.did, spaceNotifyLimits[0].limit-1)
		mustOK(t, authRevoke(t, r.pds2, alice, sp, jtis, bob.did, ""))
		res := authRevoke(t, r.pds2, alice, sp, []string{"another-jti"}, bob.did, "")
		expectErr(t, res, 429, "RateLimitExceeded")

		var n int64
		if err := r.pds2.s.db.Client().Model(&models.RevokedSpaceCredential{}).Where("space = ?", sp).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("want only the allowed revocation stored, got %d rows", n)
		}

		// Another issuer has its own budget: bob is refused for not being the
		// authority, not for alice's volume.
		expectErr(t, authRevoke(t, r.pds2, bob, sp, jtis, bob.did, ""), 403, "Forbidden")
	})

	t.Run("notifyCredentialsRevoked enforces the daily limit", func(t *testing.T) {
		sp := createSpace(t, r.dan, spaceOpts{skey: "daily-revocation-space"})
		limiter := &r.pds2.s.notifyRevokedLimits
		fillSpaceNotifyWindow(limiter, 1, r.dan.did, spaceNotifyLimits[1].limit)
		expectErr(t, authRevoke(t, r.pds2, r.dan, sp, []string{"jti"}, bob.did, ""), 429, "RateLimitExceeded")
	})

	t.Run("notifyRepoUpdate counts requests per issuer", func(t *testing.T) {
		sp := createSpace(t, alice, spaceOpts{members: []*actor{bob}, skey: "notify-limit-space"})
		mustOK(t, doWrite(bob, sp, writeOpts{}))
		rev := *repoState(t, bob, sp).Rev
		r.net.waitSpaceJobs()

		// bob's write already notified pds1 once; start from a known count.
		limiter := &r.pds1.s.notifyRepoUpdateLimits
		*limiter = spaceNotifyLimiter{}
		fillSpaceNotifyWindow(limiter, 0, bob.did, spaceNotifyLimits[0].limit-1)
		mustOK(t, syncNotify(t, r, bob, syncNotifyBody(sp, bob.did, rev, nil), syncNotifyOpts{}))
		expectErr(t, syncNotify(t, r, bob, syncNotifyBody(sp, bob.did, rev, nil), syncNotifyOpts{}), 429, "RateLimitExceeded")

		// The endpoints keep separate budgets, as the reference's route limits do.
		if !r.pds1.s.notifyRevokedLimits.allow(bob.did, time.Now()) {
			t.Fatal("notifyRepoUpdate volume spent the notifyCredentialsRevoked budget")
		}
	})
}

// verifyServiceAuth accepts any #fragment on iss, so a raw-iss key let one
// signer mint a fresh budget per fragment. Fragment and case variants of one
// DID must share its budget, and its single limiter entry.
func TestSpaceNotifyRateLimitKeysOnBareDID(t *testing.T) {
	t.Run("fragment variants of a real signer are refused once its budget is spent", func(t *testing.T) {
		r := newSyncNet(t)
		alice, bob := r.alice, r.bob
		sp := createSpace(t, alice, spaceOpts{members: []*actor{bob}})
		limiter := &r.pds2.s.notifyRevokedLimits
		fillSpaceNotifyWindow(limiter, 0, alice.did, spaceNotifyLimits[0].limit)

		for _, frag := range []string{"#r1", "#r2", "#atproto"} {
			tok, err := mintServiceAuth(alice.key, alice.did+frag, bob.did, "com.atproto.space.notifyCredentialsRevoked", time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			res := r.pds2.post("com.atproto.space.notifyCredentialsRevoked",
				map[string]any{"space": sp, "credentials": []string{"jti"}},
				map[string]string{"Authorization": "Bearer " + tok})
			expectErr(t, res, 429, "RateLimitExceeded")
		}
	})

	t.Run("variants share one entry", func(t *testing.T) {
		var l spaceNotifyLimiter
		now := time.Now()
		base := "did:web:Example.COM"
		for i := range spaceNotifyLimits[0].limit {
			iss := base
			switch i % 3 {
			case 1:
				iss = fmt.Sprintf("%s#r%d", base, i)
			case 2:
				iss = strings.ToLower(base)
			}
			if !l.allow(iss, now) {
				t.Fatalf("refused request %d (%s) within the budget", i, iss)
			}
		}
		if l.allow("did:web:example.com#another", now) {
			t.Fatal("a fragment variant got past a spent budget")
		}
		if n := len(l.windows[0].windows); n != 1 {
			t.Fatalf("limiter holds %d entries for one DID, want 1", n)
		}
		if !l.allow("did:web:other.example", now) {
			t.Fatal("a different DID was refused")
		}
	})
}
