package untrusted

import (
	"io"

	"github.com/bluesky-social/gttp"
)

// MaxText is the most that a document from another server can have. It is the
// reference's limit for the documents it fetches (fetch.maxResponseSize in config.ts).
const MaxText = 512 << 10

// Read reads all of a document, or fails with gttp.ErrResponseTooLarge.
func Read(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxText+1))
	if err == nil && len(b) > MaxText {
		return nil, gttp.ErrResponseTooLarge
	}
	return b, err
}
