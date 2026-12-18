package scopes

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/untrusted"
)

// maxErrorText is the most of an error's text that is kept and logged. It can repeat
// what another server says.
const maxErrorText = 1000

// lookupLimits are what a lookupCache keeps. The largest permission set known
// (app.bsky.authFullApp) takes 6.6 KB as JSON.
var lookupLimits = untrusted.Limits{Entries: 2000, Bytes: 16 << 20, EntryBytes: 128 << 10}

// lookupCache keeps the answers for names of lexicons and their authorities. An answer
// that had to go only has to be looked up again.
type lookupCache struct {
	answers *untrusted.Cache[lookupAnswer]
}

type lookupAnswer struct {
	value any
	err   error
}

func newLookupCache() *lookupCache {
	return &lookupCache{untrusted.NewCache[lookupAnswer](lookupLimits)}
}

// lookup is what c has for name, or what find says, which c keeps: for hitTTL what
// was found, for missTTL a failure.
func lookup[V any](ctx context.Context, c *lookupCache, name string, hitTTL, missTTL time.Duration, find func() (V, error)) (V, error) {
	if a, ok := c.answers.Get(name); ok {
		v, _ := a.value.(V)
		return v, a.err
	}
	v, err := find()
	if err == nil {
		kept, n := untrusted.Compact(v)
		c.answers.Put(name, lookupAnswer{value: kept}, n, hitTTL)
		return v, nil
	}
	if text := err.Error(); len(text) > maxErrorText {
		err = errors.New(shortText(text, maxErrorText))
	}
	// That the caller left or ran out of time says nothing about the name.
	if ctx.Err() == nil {
		// Only the text: what else is in an error can be of any size.
		c.answers.Put(name, lookupAnswer{err: errors.New(err.Error())}, len(err.Error()), missTTL)
	}
	return v, err
}

// shortText is s, or its beginning if it has more than n bytes, up to the last
// whole character.
func shortText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "..."
}
