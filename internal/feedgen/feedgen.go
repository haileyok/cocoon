// Package feedgen reads the service DID out of an app.bsky.feed.generator
// record value, as returned by com.atproto.repo.getRecord.
package feedgen

import (
	"encoding/json"
	"errors"
	"fmt"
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
