// Package feedgen reads the service DID out of an app.bsky.feed.generator
// record value, as returned by com.atproto.repo.getRecord.
package feedgen

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/haileyok/cocoon/internal/xrpcclient"
)

// NSID is the feed generator record type.
const NSID = "app.bsky.feed.generator"

// ErrNotFeedGenerator means the value is a well-formed record of some other
// type. Callers report it as a client error.
var ErrNotFeedGenerator = errors.New("record is not a feed generator")

// DID returns the generator's did field. It returns ErrNotFeedGenerator when
// $type names another record type (whatever its other fields hold), and any
// other error when the value is not a JSON object with a string $type or, for
// a generator, when did is present but not a string. Other generator fields
// are not looked at: indigo decoded the whole record and failed on a
// malformed avatar or facet, which cocoon never reads.
func DID(value []byte) (string, error) {
	var te struct {
		Type string `json:"$type"`
	}
	if err := json.Unmarshal(value, &te); err != nil {
		return "", err
	}
	switch te.Type {
	case "":
		return "", errors.New("record has no $type")
	case NSID:
	default:
		return "", fmt.Errorf("%w: %q", ErrNotFeedGenerator, te.Type)
	}
	var gen struct {
		DID string `json:"did"`
	}
	if err := json.Unmarshal(value, &gen); err != nil {
		return "", err
	}
	return gen.DID, nil
}

// Lookup fetches the generator record at repo/collection/rkey from the
// AppView at host with com.atproto.repo.getRecord and returns its did. Errors:
// an *xrpcclient.Error for a non-200 response, ErrNotFeedGenerator for a
// record of another type, and any other error for a transport failure or an
// undecodable response or record.
func Lookup(ctx context.Context, hc *http.Client, host, repo, collection, rkey string) (string, error) {
	// Same fields and JSON handling as indigo's RepoGetRecord_Output; value
	// is kept raw.
	var rec struct {
		Cid   *string         `json:"cid,omitempty"`
		Uri   string          `json:"uri"`
		Value json.RawMessage `json:"value"`
	}
	err := xrpcclient.Query(ctx, hc, host, "com.atproto.repo.getRecord", url.Values{
		"collection": {collection},
		"repo":       {repo},
		"rkey":       {rkey},
	}, &rec)
	if err != nil {
		return "", err
	}
	if rec.Value == nil {
		return "", errors.New("getRecord response has no value")
	}
	return DID(rec.Value)
}
