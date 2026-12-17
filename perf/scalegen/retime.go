package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/haileyok/cocoon/perf/internal/pclient"
)

// runRetime makes a snapshot as good as new: it moves the times in the event log
// so that the last event is from now, and gives the sessions another 90 days,
// with new tokens in the seed file. The servers look at both: cocoon deletes
// events after 72 hours, and the reference does not send older ones than its
// limit. The events' own times, inside them, stay.
func runRetime(args []string) error {
	fs := flag.NewFlagSet("retime", flag.ExitOnError)
	state := fs.String("state", "", "snapshot of either server")
	_ = fs.Parse(args)
	if b, _ := os.ReadFile(filepath.Join(*state, "scale.json")); len(b) == 0 {
		return fmt.Errorf("%q has no scale.json", *state)
	}
	seedPath := filepath.Join(*state, "seed.json")
	seed, err := pclient.LoadSeed(seedPath)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	expires := now.Add(tokenLifetime)
	ref := false
	path := filepath.Join(*state, "data", "cocoon.db")
	if _, err := os.Stat(path); err != nil {
		path, ref = filepath.Join(*state, "data", "sequencer.sqlite"), true
	}
	db, err := openDatabase(path, 1<<20)
	if err != nil {
		return err
	}
	table, column, seq := "event_records", "created_at", "seq"
	if ref {
		table, column = "repo_seq", `"sequencedAt"`
	}
	times, err := db.strings(fmt.Sprintf("SELECT %s FROM %s ORDER BY %s DESC LIMIT 1", column, table, seq))
	if err != nil || len(times) != 1 {
		return fmt.Errorf("%s: no last event: %w", path, err)
	}
	layout := "2006-01-02 15:04:05.999999999-07:00"
	if ref {
		layout = "2006-01-02T15:04:05.000Z"
	}
	last, err := time.Parse(layout, times[0])
	if err != nil {
		return err
	}
	by := now.Sub(last)
	// The same text as before, but with only three digits of the second.
	format := "strftime('%Y-%m-%d %H:%M:%f', " + column + ", ?) || '+00:00'"
	if ref {
		format = "strftime('%Y-%m-%dT%H:%M:%f', " + column + ", ?) || 'Z'"
	}
	if err := db.exec(fmt.Sprintf("UPDATE %s SET %s = %s", table, column, format), fmt.Sprintf("%+.3f seconds", by.Seconds())); err != nil {
		return err
	}
	var signer *cocoonSigner
	var secret []byte
	if ref {
		if err := db.close(); err != nil {
			return err
		}
		if db, err = openDatabase(filepath.Join(*state, "data", "account.sqlite"), 1<<20); err != nil {
			return err
		}
		if secret, err = os.ReadFile(filepath.Join(*state, "session.secret")); err != nil {
			return err
		}
		secret = []byte(strings.TrimSpace(string(secret)))
	} else if signer, err = newCocoonSigner(*state, cocoonServiceDID); err != nil {
		return err
	}
	for _, sa := range seed.Accounts {
		a := &account{did: sa.DID}
		var claims struct{ Jti, Sid string }
		if err := readClaims(sa.Refresh, &claims); err != nil {
			return err
		}
		t := tokens{jti: claims.Jti, session: claims.Sid}
		if ref {
			if t, err = refSessionWith(t.jti, secret, refServiceDID, a, now); err == nil {
				err = db.exec(`UPDATE refresh_token SET "expiresAt"=? WHERE id=?`, expires.Format("2006-01-02T15:04:05.000Z"), t.jti)
			}
		} else if t, err = signer.sessionWith(t, a, now); err == nil {
			if err = db.exec("UPDATE sessions SET expires_at=? WHERE id=?", sqliteTime(expires.UnixMicro()), t.session); err == nil {
				err = db.exec("UPDATE session_refresh_tokens SET expires_at=? WHERE id=?", sqliteTime(expires.UnixMicro()), t.jti)
			}
		}
		if err != nil {
			return err
		}
		sa.AccessJwt, sa.Refresh = t.access, t.refresh
	}
	if err := db.close(); err != nil {
		return err
	}
	if ref {
		cache, err := openDatabase(filepath.Join(*state, "data", "did_cache.sqlite"), 1<<20)
		if err != nil {
			return err
		}
		if err := cache.exec(`UPDATE did_doc SET "updatedAt"=?`, expires.UnixMilli()); err != nil {
			return err
		}
		if err := cache.close(); err != nil {
			return err
		}
	}
	log.Printf("moved the events by %s; sessions last until %s", by.Round(time.Second), expires.Format(time.DateOnly))
	return seed.Save(seedPath)
}

func readClaims(token string, to any) error {
	_, rest, _ := strings.Cut(token, ".")
	body, _, ok := strings.Cut(rest, ".")
	if !ok {
		return fmt.Errorf("not a token: %q", token)
	}
	b, err := rawURL.DecodeString(body)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, to)
}
