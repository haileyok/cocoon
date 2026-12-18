package scopes

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/lexschema"
	"github.com/haileyok/cocoon/internal/untrusted"
	"github.com/jcalabro/atmos"
)

// LexiconStore has the last good lexicons that tokens were issued with. They are used
// while the current ones can't be had, also when that is because they were deleted, as
// in the reference. An author who wants to withdraw a permission set has to publish one
// without permissions, or something else, under its name.
//
// The store sees to its own errors: without it, or with one that fails, a lexicon that
// can't be had is an error for who needs it.
type LexiconStore interface {
	// Has reports whether a document is kept for nsid.
	Has(ctx context.Context, nsid string) bool
	// Last returns the document that is kept for nsid, or "". It is used because of err,
	// which was the answer to the lookup.
	Last(ctx context.Context, nsid string, err error) string
	// Replace puts doc, the current document, in the place of the one that is kept for
	// nsid. If there is none, it does nothing.
	Replace(ctx context.Context, nsid, doc string)
	// Keep keeps doc for nsid, for a token that was issued to the account did.
	Keep(ctx context.Context, did, nsid, doc string)
}

// lexicon is what scopes need of a lexicon document.
type lexicon struct {
	Document string
	// Set is the main definition if that is a permission set, and SetSpaces are the
	// set's permissions for spaces.
	Set       *lexschema.SchemaPermissionSet
	SetSpaces []*SpacePermission
	// IsSpace says that the main definition is a space type. Collections are the ones it
	// declares.
	IsSpace     bool
	Collections []string
}

func parseLexicon(nsid string, doc []byte) (*lexicon, error) {
	data, err := lexdata.ParseJSON(doc)
	if err != nil {
		return nil, fmt.Errorf("invalid lexicon %q: %w", nsid, err)
	}
	l := &lexicon{Document: string(doc)}
	defs, _ := data["defs"].(map[string]any)
	if main, _ := defs["main"].(map[string]any); main["type"] == "space" {
		l.IsSpace = true
		l.Collections, err = SpaceCollectionsFromLexicon(data)
		return l, err
	}
	var sf lexschema.SchemaFile
	if err := json.Unmarshal(doc, &sf); err != nil {
		return nil, fmt.Errorf("invalid lexicon %q: %w", nsid, err)
	}
	if set, ok := sf.Defs["main"].Inner.(lexschema.SchemaPermissionSet); ok {
		l.Set = &set
		l.SetSpaces, err = SpacePermissionsFromLexicon(nsid, data)
	}
	return l, err
}

// SetStore installs what keeps the last good lexicons, before the resolver is first used.
func (r *LexiconResolver) SetStore(store LexiconStore) { r.store = store }

// lexicon returns the lexicon that nsid names, the last good one if the current one
// can't be had.
func (r *LexiconResolver) lexicon(ctx context.Context, nsid string) (*lexicon, error) {
	return lookup(ctx, r.cache, nsid, r.posTTL, r.negTTL, func(ctx context.Context) (*lexicon, error) {
		l, err := r.current(ctx, nsid)
		if err == nil || r.store == nil {
			return l, err
		}
		if doc := r.store.Last(ctx, nsid, err); doc != "" {
			if last, lastErr := parseLexicon(nsid, []byte(doc)); lastErr == nil {
				return last, nil
			}
		}
		return nil, err
	})
}

// current looks up the lexicon that nsid names. If there is a last good one, it gives up
// after lastAfter.
func (r *LexiconResolver) current(ctx context.Context, nsid string) (*lexicon, error) {
	parsed, err := atmos.ParseNSID(nsid)
	if err != nil {
		return nil, fmt.Errorf("invalid nsid %q: %w", nsid, err)
	}
	fetching, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	if r.store != nil {
		defer time.AfterFunc(r.lastAfter, func() {
			if r.store.Has(fetching, nsid) {
				stop(fmt.Errorf("lexicon %q took more than %s", nsid, r.lastAfter))
			}
		}).Stop()
	}
	doc, err := r.fetchLexicon(fetching, parsed)
	if err != nil {
		if cause := context.Cause(fetching); cause != nil && ctx.Err() == nil {
			return nil, cause
		}
		return nil, fmt.Errorf("could not resolve lexicon %q: %w", nsid, err)
	}
	var l *lexicon
	err = untrusted.Decode(ctx, len(doc), func() (err error) { l, err = parseLexicon(nsid, doc); return err })
	if err != nil {
		return nil, err
	}
	if r.store != nil {
		// Also if everybody who waited for it has left meanwhile.
		r.store.Replace(context.WithoutCancel(ctx), nsid, l.Document)
	}
	return l, nil
}

// Keep keeps the lexicons that nsids name for later, as far as they were just used: a
// token was issued to the account did with them. Only then, because anybody can have a
// name looked up.
func (r *LexiconResolver) Keep(ctx context.Context, did string, nsids []string) {
	if r.store == nil {
		return
	}
	for _, nsid := range nsids {
		if a, ok := r.cache.answers.Get(nsid); ok {
			if l, ok := a.value.(*lexicon); ok && (l.Set != nil || l.IsSpace) {
				r.store.Keep(ctx, did, nsid, l.Document)
			}
		}
	}
}
