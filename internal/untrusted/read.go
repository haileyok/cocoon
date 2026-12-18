package untrusted

import (
	"io"
	"strings"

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

// ShortText is s, or its beginning if it has more than n bytes, up to the last whole
// character.
func ShortText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "..."
}
