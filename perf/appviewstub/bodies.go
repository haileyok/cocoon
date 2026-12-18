package main

import (
	"crypto/sha256"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/jcalabro/atmos/cbor"
)

// The bodies below satisfy the lexicons, because the reference PDS checks an
// answer before it merges records into it. They are about as large, and
// compress about as well, as the real AppView's.

func cid(n int) string {
	return cbor.ComputeCID(cbor.CodecDagCBOR, fmt.Appendf(nil, "cid %d", n)).String()
}

func did(n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
	sum := sha256.Sum256(fmt.Appendf(nil, "did %d", n))
	b := make([]byte, 24)
	for i := range b {
		b[i] = alphabet[sum[i]&31]
	}
	return "did:plc:" + string(b)
}

func at(n int) string {
	return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(n) * 97 * time.Second).Format("2006-01-02T15:04:05.000Z")
}

func avatar(n int) string {
	return "https://cdn.bsky.app/img/avatar/plain/" + did(n) + "/" + cid(n)
}

var words = strings.Fields(`the a to and of in is it you that was for on are with as i his they be at one have this
from or had by not word but what some we can out other were all there when up use your how said an each she which do
their time if will way about many then them write would like so these her long make thing see him two has look more day
could go come did number sound no most people my over know water than call first who may down side been now find any new
work part take get place made live where after back little only round man year came show every good me give our under`)

func text(r *rand.Rand, most int) string {
	var b strings.Builder
	for n := 3 + r.IntN(most); n > 0; n-- {
		b.WriteString(words[r.IntN(len(words))])
		b.WriteByte(' ')
	}
	return strings.TrimSpace(b.String())
}

func basicView(n int) map[string]any {
	return map[string]any{
		"did": did(n), "handle": fmt.Sprintf("someone%d.bsky.social", n), "displayName": fmt.Sprintf("Someone %d", n),
		"avatar": avatar(n), "associated": map[string]any{"chat": map[string]any{"allowIncoming": "following"}},
		"viewer": map[string]any{"muted": false, "blockedBy": false, "following": "at://" + did(0) + "/app.bsky.graph.follow/3l" + cid(n)[40:51]},
		"labels": []any{}, "createdAt": at(n),
	}
}

func profileView(n int) map[string]any {
	p := basicView(n)
	p["description"] = text(rand.New(rand.NewPCG(1, uint64(n))), 40)
	p["banner"] = "https://cdn.bsky.app/img/banner/plain/" + did(n) + "/" + cid(n+1)
	p["followersCount"], p["followsCount"], p["postsCount"] = 1200+n, 340+n, 5600+n
	p["indexedAt"] = at(n)
	return p
}

func feed(n int) []any {
	items := make([]any, n)
	for i := range items {
		r := rand.New(rand.NewPCG(2, uint64(i)))
		author := 100 + r.IntN(60)
		record := map[string]any{"$type": "app.bsky.feed.post", "text": text(r, 45), "createdAt": at(i), "langs": []string{"en"}}
		post := map[string]any{
			"uri": fmt.Sprintf("at://%s/app.bsky.feed.post/3l%s", did(author), cid(i)[40:51]), "cid": cid(i),
			"author": basicView(author), "record": record,
			"bookmarkCount": r.IntN(9), "replyCount": r.IntN(50), "repostCount": r.IntN(200), "likeCount": r.IntN(3000), "quoteCount": r.IntN(20),
			"indexedAt": at(i), "viewer": map[string]any{"bookmarked": false, "threadMuted": false, "embeddingDisabled": false}, "labels": []any{},
		}
		if r.IntN(3) == 0 {
			image := map[string]any{"$type": "blob", "ref": map[string]any{"$link": blobCID(i)}, "mimeType": "image/jpeg", "size": 300000 + i}
			ratio := map[string]any{"width": 1200, "height": 900}
			record["embed"] = map[string]any{"$type": "app.bsky.embed.images", "images": []any{map[string]any{"alt": text(r, 20), "image": image, "aspectRatio": ratio}}}
			post["embed"] = map[string]any{"$type": "app.bsky.embed.images#view", "images": []any{map[string]any{
				"thumb":    "https://cdn.bsky.app/img/feed_thumbnail/plain/" + did(author) + "/" + blobCID(i),
				"fullsize": "https://cdn.bsky.app/img/feed_fullsize/plain/" + did(author) + "/" + blobCID(i),
				"alt":      "", "aspectRatio": ratio}}}
		}
		item := map[string]any{"post": post}
		if r.IntN(4) == 0 {
			item["reason"] = map[string]any{"$type": "app.bsky.feed.defs#reasonRepost", "by": basicView(author + 1), "indexedAt": at(i), "uri": "at://" + did(author+1) + "/app.bsky.feed.repost/3l" + cid(i + 1)[40:51], "cid": cid(i + 1)}
		}
		items[i] = item
	}
	return items
}

func blobCID(n int) string {
	return cbor.ComputeCID(cbor.CodecRaw, fmt.Appendf(nil, "blob %d", n)).String()
}

func notifications(n int) any {
	items := make([]any, n)
	for i := range items {
		r := rand.New(rand.NewPCG(3, uint64(i)))
		author := profileView(200 + i)
		for _, k := range []string{"banner", "followersCount", "followsCount", "postsCount"} {
			delete(author, k)
		}
		subject := fmt.Sprintf("at://%s/app.bsky.feed.post/3l%s", did(0), cid(i)[40:51])
		items[i] = map[string]any{
			"uri": fmt.Sprintf("at://%s/app.bsky.feed.like/3l%s", did(200+i), cid(i + 500)[40:51]), "cid": cid(i + 500),
			"author": author, "reason": "like", "reasonSubject": subject, "isRead": r.IntN(2) == 0, "indexedAt": at(i), "labels": []any{},
			"record": map[string]any{"$type": "app.bsky.feed.like", "createdAt": at(i), "subject": map[string]any{"uri": subject, "cid": cid(i)}},
		}
	}
	return map[string]any{"cursor": at(0), "notifications": items, "priority": false, "seenAt": at(1)}
}

func convos(n int) []any {
	items := make([]any, n)
	for i := range items {
		items[i] = map[string]any{
			"id": cid(i)[30:43], "rev": "2222222222222", "muted": false, "status": "accepted", "unreadCount": i % 3,
			"members": []any{basicView(0), basicView(300 + i)},
			"lastMessage": map[string]any{"$type": "chat.bsky.convo.defs#messageView", "id": cid(i)[30:43], "rev": "2222222222222",
				"text": text(rand.New(rand.NewPCG(4, uint64(i))), 25), "sender": map[string]any{"did": did(300 + i)}, "sentAt": at(i)},
		}
	}
	return items
}
