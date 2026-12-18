package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"os"
	"time"

	"github.com/haileyok/cocoon/perf/internal/pclient"
)

// kept is what a run leaves in the -keep file for the next one on the same
// server: a refresh token is good for one exchange, and it takes the server long
// to check the passwords for new OAuth sessions.
type kept struct {
	Refresh []string      `json:"refresh"`
	Nonce   string        `json:"nonce"`
	Oauth   []keptSession `json:"oauth"`
}

type keptSession struct {
	DID     string `json:"did"`
	Key     []byte `json:"key"`
	Access  string `json:"access"`
	Refresh string `json:"refresh"`
}

func (lg *loadgen) readKept() (k kept, err error) {
	if lg.cfg.keep == "" {
		return k, nil
	}
	b, err := os.ReadFile(lg.cfg.keep)
	if errors.Is(err, fs.ErrNotExist) {
		return k, nil
	} else if err != nil {
		return k, err
	}
	return k, json.Unmarshal(b, &k)
}

// writeKept keeps the tokens that this run used and leaves the others as they are.
func (lg *loadgen) writeKept() error {
	if lg.cfg.keep == "" {
		return nil
	}
	k, err := lg.readKept()
	if err != nil {
		return err
	}
	if refreshTokens != nil {
		k.Refresh = nil
		for len(refreshTokens) > 0 {
			k.Refresh = append(k.Refresh, <-refreshTokens)
		}
	}
	if as.sessions != nil {
		k.Oauth = nil
		if n := as.nonce.Load(); n != nil {
			k.Nonce = *n
		}
		for _, s := range as.sessions {
			key, err := x509.MarshalPKCS8PrivateKey(s.key)
			if err != nil {
				return err
			}
			k.Oauth = append(k.Oauth, keptSession{s.account.DID, key, s.access, s.refresh})
		}
	}
	b, err := json.Marshal(k)
	if err != nil {
		return err
	}
	return os.WriteFile(lg.cfg.keep, b, 0o600)
}

// keptOauth takes over the OAuth sessions of the run before, if there are any.
func (lg *loadgen) keptOauth() (bool, error) {
	k, err := lg.readKept()
	if err != nil || len(k.Oauth) == 0 {
		return false, err
	}
	as.nonce.Store(&k.Nonce)
	for _, ks := range k.Oauth {
		key, err := x509.ParsePKCS8PrivateKey(ks.Key)
		if err != nil {
			return false, err
		}
		s := &oauthSession{account: &pclient.Account{DID: ks.DID}, key: key.(*ecdsa.PrivateKey), access: ks.Access, refresh: ks.Refresh}
		if a := lg.byDID[ks.DID]; a != nil {
			s.account = a
		}
		if s.jwk, err = publicJWK(s.key); err != nil {
			return false, err
		}
		as.sessions = append(as.sessions, s)
	}
	log.Printf("took over %d OAuth sessions", len(as.sessions))
	return true, nil
}

// whole is timed for a request that has to end even when the run is over, because
// its answer is needed afterwards. It doesn't count then.
func (lg *loadgen) whole(ctx context.Context, name string, fn func(context.Context) error) error {
	start := time.Now()
	err := fn(context.WithoutCancel(ctx))
	if d := time.Since(start); ctx.Err() == nil {
		lg.stats.record(name, d, 0, err)
	}
	return err
}
