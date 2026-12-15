// Package records generates plausible Bluesky records for perf runs.
package records

import (
	"crypto/sha256"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/jcalabro/atmos/cbor"
)

var words = strings.Fields(`the a an of to and in is it for on with as at by this that from be are was were
have has had not but or if then so just like really very much more most some any all each every
post thread reply quote image photo video link news today tomorrow yesterday night morning
cat dog bird coffee tea code bug fix deploy ship server client network relay firehose repo record
blue sky cloud rain sun snow tree river mountain city street music song album game book movie`)

// Text is a random sentence of about n words.
func Text(r *rand.Rand, n int) string {
	var b strings.Builder
	for i := range n {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(words[r.IntN(len(words))])
	}
	return b.String()
}

// FakeCID is a valid dag-cbor CID derived from seed, for strong refs to
// records that need not exist.
func FakeCID(seed string) string {
	h := sha256.Sum256([]byte(seed))
	return cbor.ComputeCID(cbor.CodecDagCBOR, h[:]).String()
}

// FakeDID is a syntactically valid did:plc derived from seed.
func FakeDID(seed string) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
	h := sha256.Sum256([]byte(seed))
	var b strings.Builder
	b.WriteString("did:plc:")
	for i := range 24 {
		b.WriteByte(alphabet[int(h[i])%32])
	}
	return b.String()
}

func now() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000Z") }

// Blob is a blob reference for embedding.
type Blob struct {
	CID      string
	MimeType string
	Size     int64
}

func (b Blob) ref() map[string]any {
	return map[string]any{"$type": "blob", "ref": map[string]any{"$link": b.CID}, "mimeType": b.MimeType, "size": b.Size}
}

func Post(r *rand.Rand, images []Blob) map[string]any {
	p := map[string]any{
		"$type":     "app.bsky.feed.post",
		"text":      Text(r, 5+r.IntN(40)),
		"createdAt": now(),
		"langs":     []string{"en"},
	}
	if len(images) > 0 {
		imgs := make([]map[string]any, len(images))
		for i, b := range images {
			imgs[i] = map[string]any{"image": b.ref(), "alt": Text(r, 4), "aspectRatio": map[string]any{"width": 1200, "height": 800}}
		}
		p["embed"] = map[string]any{"$type": "app.bsky.embed.images", "images": imgs}
	}
	if r.IntN(4) == 0 {
		parent := map[string]any{"uri": fmt.Sprintf("at://%s/app.bsky.feed.post/3l%011d", FakeDID(fmt.Sprint(r.Int())), r.IntN(1e9)), "cid": FakeCID(fmt.Sprint(r.Int()))}
		p["reply"] = map[string]any{"root": parent, "parent": parent}
	}
	return p
}

func strongRef(r *rand.Rand, collection string) map[string]any {
	return map[string]any{
		"uri": fmt.Sprintf("at://%s/%s/3l%011d", FakeDID(fmt.Sprint(r.IntN(50000))), collection, r.IntN(1e9)),
		"cid": FakeCID(fmt.Sprint(r.Int())),
	}
}

func Like(r *rand.Rand) map[string]any {
	return map[string]any{"$type": "app.bsky.feed.like", "subject": strongRef(r, "app.bsky.feed.post"), "createdAt": now()}
}

func Repost(r *rand.Rand) map[string]any {
	return map[string]any{"$type": "app.bsky.feed.repost", "subject": strongRef(r, "app.bsky.feed.post"), "createdAt": now()}
}

func Follow(r *rand.Rand) map[string]any {
	return map[string]any{"$type": "app.bsky.graph.follow", "subject": FakeDID(fmt.Sprint(r.IntN(200000))), "createdAt": now()}
}

func Profile(r *rand.Rand, name string, avatar *Blob) map[string]any {
	p := map[string]any{"$type": "app.bsky.actor.profile", "displayName": name, "description": Text(r, 20)}
	if avatar != nil {
		p["avatar"] = avatar.ref()
	}
	return p
}

// Random picks a record by the rough mix of a typical account: mostly likes,
// then posts, follows and reposts. It returns the collection and the record.
func Random(r *rand.Rand, images []Blob) (string, map[string]any) {
	switch n := r.IntN(100); {
	case n < 50:
		return "app.bsky.feed.like", Like(r)
	case n < 70:
		var imgs []Blob
		if len(images) > 0 && r.IntN(5) == 0 {
			imgs = images[:1+r.IntN(len(images))]
		}
		return "app.bsky.feed.post", Post(r, imgs)
	case n < 88:
		return "app.bsky.graph.follow", Follow(r)
	default:
		return "app.bsky.feed.repost", Repost(r)
	}
}

// SpaceRecord is a small chat-like record for space repos.
func SpaceRecord(r *rand.Rand, collection string) map[string]any {
	return map[string]any{"$type": collection, "text": Text(r, 3+r.IntN(25)), "createdAt": now()}
}

// ForCollection makes a record for the given collection (one of the
// collections Random produces, or the profile).
func ForCollection(r *rand.Rand, collection string) map[string]any {
	switch collection {
	case "app.bsky.feed.post":
		return Post(r, nil)
	case "app.bsky.feed.like":
		return Like(r)
	case "app.bsky.feed.repost":
		return Repost(r)
	case "app.bsky.graph.follow":
		return Follow(r)
	case "app.bsky.actor.profile":
		return Profile(r, Text(r, 2), nil)
	default:
		return map[string]any{"$type": collection, "text": Text(r, 8), "createdAt": now()}
	}
}
