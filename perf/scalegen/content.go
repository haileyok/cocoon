package main

import (
	"crypto/sha256"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/jcalabro/atmos/cbor"
)

// record is one record as it is stored.
type record struct {
	kind       kind
	collection string
	rkey       string
	cid        cbor.CID
	value      []byte
	subject    string // what its backlink points to, as in the reference PDS
	blobs      []blob
}

type blob struct {
	cid  cbor.CID
	size int
	acct *account
	n    int // its number in the account: 0 is the avatar, j+1 the j'th post's image
}

var words = strings.Fields(`the a to and of in is it you that was for on are with as i his they be at one have this
from or had by not word but what some we can out other were all there when up use your how said an each she which do
their time if will way about many then them write would like so these her long make thing see him two has look more day
could go come did number sound no most people my over know water than call first who may down side been now find any new
work part take get place made live where after back little only round man year came show every good me give our under`)

func appendSentence(buf []byte, r *rand.Rand, n int) []byte {
	var b [1024]byte
	s := b[:0]
	for i := range n {
		if i > 0 {
			s = append(s, ' ')
		}
		s = append(s, words[r.IntN(len(words))]...)
	}
	return cbor.AppendText(buf, string(s))
}

func iso(us int64) string { return time.UnixMicro(us).UTC().Format("2006-01-02T15:04:05.000Z") }

func appendBlob(buf []byte, b *blob) []byte {
	buf = cbor.AppendMapHeader(buf, 4)
	buf = cbor.AppendTextKey(buf, "ref")
	buf = cbor.AppendCIDLink(buf, &b.cid)
	buf = cbor.AppendTextKey(buf, "size")
	buf = cbor.AppendInt(buf, int64(b.size))
	buf = cbor.AppendTextKey(buf, "$type")
	buf = cbor.AppendText(buf, "blob")
	buf = cbor.AppendTextKey(buf, "mimeType")
	return cbor.AppendText(buf, "image/jpeg")
}

func appendRef(buf []byte, uri string, c *cbor.CID) []byte {
	buf = cbor.AppendMapHeader(buf, 2)
	buf = cbor.AppendTextKey(buf, "cid")
	buf = cbor.AppendText(buf, c.String())
	buf = cbor.AppendTextKey(buf, "uri")
	return cbor.AppendText(buf, uri)
}

// blobData is the contents of a blob: noise after a JPEG signature.
func (m *model) blobData(a *account, n int) []byte {
	h := sha256.Sum256(fmt.Appendf(nil, "blob %d %d %d", m.Seed, a.idx, n))
	r := rand.New(rand.NewPCG(mix(uint64(h[0]), uint64(a.idx)), uint64(n)))
	size := m.BlobKB*256 + r.IntN(m.BlobKB*1536)
	b := make([]byte, size)
	_, _ = rand.NewChaCha8(h).Read(b)
	copy(b, []byte{0xff, 0xd8, 0xff, 0xe0})
	return b
}

func (m *model) blob(a *account, n int) blob {
	b := m.blobData(a, n)
	return blob{cid: cbor.ComputeCID(cbor.CodecRaw, b), size: len(b), acct: a, n: n}
}

func finish(k kind, rkey string, value []byte) *record {
	return &record{kind: k, collection: collections[k], rkey: rkey, value: value, cid: cbor.ComputeCID(cbor.CodecDagCBOR, value)}
}

func (m *model) rand(a *account, j int) *rand.Rand {
	return rand.New(rand.NewPCG(mix(m.Seed, uint64(a.idx), saltText), uint64(j)))
}

func (m *model) profile(a *account, j int, avatar *blob) *record {
	r := m.rand(a, j)
	n := uint64(3)
	if avatar != nil {
		n++
	}
	buf := cbor.AppendMapHeader(make([]byte, 0, 400), n)
	buf = cbor.AppendTextKey(buf, "$type")
	buf = cbor.AppendText(buf, collections[kindProfile])
	if avatar != nil {
		buf = cbor.AppendTextKey(buf, "avatar")
		buf = appendBlob(buf, avatar)
	}
	buf = cbor.AppendTextKey(buf, "description")
	buf = appendSentence(buf, r, 5+r.IntN(30))
	buf = cbor.AppendTextKey(buf, "displayName")
	buf = appendSentence(buf, r, 2)
	rec := finish(kindProfile, "self", buf)
	if avatar != nil {
		rec.blobs = []blob{*avatar}
	}
	return rec
}

// post depends only on the account and j, so that a like or a reply elsewhere
// can name its CID.
func (m *model) post(a *account, j int) *record {
	r := m.rand(a, j)
	t := m.at(a, j)
	var parentURI string
	var parentCID cbor.CID
	if m.isReply(a, j) {
		for range 3 {
			b := a // a thread of its own, or an answer
			if r.IntN(3) > 0 {
				b = m.famous(r.Float64())
			}
			if k, ok := m.findPost(b, t, r.Float64(), true); ok {
				p := m.post(b, k)
				parentURI, parentCID = uriOf(b, p), p.cid
				break
			}
		}
	}
	var image *blob
	if m.hasImage(a, j) {
		b := m.blob(a, j+1)
		image = &b
	}
	n := uint64(4)
	if parentURI != "" {
		n++
	}
	if image != nil {
		n++
	}
	buf := cbor.AppendMapHeader(make([]byte, 0, 600), n)
	buf = cbor.AppendTextKey(buf, "text")
	buf = appendSentence(buf, r, 1+r.IntN(50))
	buf = cbor.AppendTextKey(buf, "$type")
	buf = cbor.AppendText(buf, collections[kindPost])
	if image != nil {
		buf = cbor.AppendTextKey(buf, "embed")
		buf = cbor.AppendMapHeader(buf, 2)
		buf = cbor.AppendTextKey(buf, "$type")
		buf = cbor.AppendText(buf, "app.bsky.embed.images")
		buf = cbor.AppendTextKey(buf, "images")
		buf = cbor.AppendArrayHeader(buf, 1)
		buf = cbor.AppendMapHeader(buf, 3)
		buf = cbor.AppendTextKey(buf, "alt")
		buf = appendSentence(buf, r, 6)
		buf = cbor.AppendTextKey(buf, "image")
		buf = appendBlob(buf, image)
		buf = cbor.AppendTextKey(buf, "aspectRatio")
		buf = cbor.AppendMapHeader(buf, 2)
		buf = cbor.AppendTextKey(buf, "width")
		buf = cbor.AppendInt(buf, 1200)
		buf = cbor.AppendTextKey(buf, "height")
		buf = cbor.AppendInt(buf, 800)
	}
	buf = cbor.AppendTextKey(buf, "langs")
	buf = cbor.AppendArrayHeader(buf, 1)
	buf = cbor.AppendText(buf, "en")
	if parentURI != "" {
		buf = cbor.AppendTextKey(buf, "reply")
		buf = cbor.AppendMapHeader(buf, 2)
		buf = cbor.AppendTextKey(buf, "root")
		buf = appendRef(buf, parentURI, &parentCID)
		buf = cbor.AppendTextKey(buf, "parent")
		buf = appendRef(buf, parentURI, &parentCID)
	}
	buf = cbor.AppendTextKey(buf, "createdAt")
	buf = cbor.AppendText(buf, iso(t))
	rec := finish(kindPost, m.rkey(a, j), buf)
	if image != nil {
		rec.blobs = []blob{*image}
	}
	return rec
}

func uriOf(a *account, r *record) string { return "at://" + a.did + "/" + r.collection + "/" + r.rkey }

// link is a like, repost, follow or block. taken has what the account has
// already linked to, because there is only one of each for a subject.
func (m *model) link(a *account, j int, k kind, taken map[uint64]struct{}) *record {
	r := m.rand(a, j)
	t := m.at(a, j)
	onPost := k == kindLike || k == kindRepost
	var subject string
	var subjectCID cbor.CID
	for range 6 {
		b := m.famous(r.Float64())
		p := 0
		if b == a {
			continue
		}
		if onPost {
			var ok bool
			if p, ok = m.findPost(b, t, r.Float64(), false); !ok {
				continue
			}
		} else if b.createdAt() > t {
			continue
		}
		key := mix(uint64(k), uint64(b.idx), uint64(p))
		if _, ok := taken[key]; ok {
			continue
		}
		taken[key] = struct{}{}
		subject = b.did
		if onPost {
			post := m.post(b, p)
			subject, subjectCID = uriOf(b, post), post.cid
		}
		break
	}
	if subject == "" { // someone on another server
		subject = didFor(m.Seed+1, r.Int())
		if onPost {
			h := sha256.Sum256([]byte(subject))
			subject += "/app.bsky.feed.post/" + m.rkey(a, j)
			subject, subjectCID = "at://"+subject, cbor.ComputeCID(cbor.CodecDagCBOR, h[:])
		}
	}
	buf := cbor.AppendMapHeader(make([]byte, 0, 300), 3)
	buf = cbor.AppendTextKey(buf, "$type")
	buf = cbor.AppendText(buf, collections[k])
	buf = cbor.AppendTextKey(buf, "subject")
	if onPost {
		buf = appendRef(buf, subject, &subjectCID)
	} else {
		buf = cbor.AppendText(buf, subject)
	}
	buf = cbor.AppendTextKey(buf, "createdAt")
	buf = cbor.AppendText(buf, iso(t))
	rec := finish(k, m.rkey(a, j), buf)
	rec.subject = subject
	return rec
}
