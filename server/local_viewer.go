package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"runtime/debug"
	"slices"
	"strings"
	"sync"

	"github.com/haileyok/cocoon/internal/jsonscan"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos"
	"github.com/labstack/echo/v4"
)

// A response is whatever the AppView the client chose says. These bound how
// much larger it can get by having a profile put into every item. They are well
// over what the lexicons allow.
const (
	maxProfileField = 16 << 10
	maxMergedItems  = 1000
)

// localViewer makes the views an AppView would of the requester's newest
// records, as the reference's LocalViewer does. JSON from the AppView goes
// through it unchanged except for what it edits. Anything it can't make sense
// of is an error, and then the AppView's answer is left as it was.
type localViewer struct {
	s    *Server
	e    echo.Context
	repo *models.RepoActor
	// author is the requester as a profileViewBasic, once something needs it.
	author func() (json.RawMessage, error)
}

func (s *Server) newLocalViewer(e echo.Context, repo *models.RepoActor, local *localRecords) *localViewer {
	v := &localViewer{s: s, e: e, repo: repo}
	v.author = sync.OnceValues(func() (json.RawMessage, error) { return v.profileViewBasic(local) })
	return v
}

func (v *localViewer) profileViewBasic(local *localRecords) (json.RawMessage, error) {
	view := jsonObject{
		{Name: "did", Value: quoteJSON(v.repo.Repo.Did)},
		{Name: "handle", Value: quoteJSON(v.repo.Handle)},
	}
	if v.repo.Handle == "" {
		view.Set("handle", quoteJSON("handle.invalid"))
	}
	profile := json.RawMessage(nil)
	if local.profile != nil {
		profile = local.profile.value
	} else {
		ctx, did := v.e.Request().Context(), v.repo.Repo.Did
		record, err := readRepo(ctx, v.s, did, func() (record models.Record, err error) {
			err = v.s.db.Raw(ctx, "SELECT value FROM records WHERE did = ? AND nsid = ? AND rkey = 'self'", nil, did, profileCollection).Scan(&record).Error
			return record, err
		})
		if err != nil {
			return nil, err
		}
		if record.Value == nil {
			return view.Encode(), nil
		}
		if profile, err = storedRecordJSON(record.Value); err != nil {
			return nil, err
		}
	}
	if err := v.updateProfile(&view, profile, "displayName", "avatar"); err != nil {
		return nil, err
	}
	return view.Encode(), nil
}

// updateProfile gives view the named fields of a profile record, and removes
// those that the record doesn't have.
func (v *localViewer) updateProfile(view *jsonObject, profile json.RawMessage, fields ...string) error {
	record, err := openObject(profile)
	if err != nil {
		return err
	}
	for _, field := range fields {
		value := record.Get(field)
		if value != nil && (field == "avatar" || field == "banner") {
			if value, err = v.imageURL(field, value); err != nil {
				return err
			}
		}
		switch {
		case len(value) > maxProfileField:
			return errors.New("profile is too large")
		case value == nil:
			view.Delete(field)
		default:
			view.Set(field, value)
		}
	}
	return nil
}

// imageURL is where to get an image of the requester's: from the AppView's CDN
// if that is configured, which has it in the size the pattern names, or else
// from here.
func (v *localViewer) imageURL(pattern string, blob json.RawMessage) (json.RawMessage, error) {
	var ref struct {
		Ref struct {
			Link string `json:"$link"`
		} `json:"ref"`
		CID string `json:"cid"` // of a legacy blob
	}
	if err := json.Unmarshal(blob, &ref); err != nil {
		return nil, err
	}
	c := ref.Ref.Link
	if c == "" {
		c = ref.CID
	}
	if c == "" {
		return nil, errors.New("blob has no CID")
	}
	did := v.repo.Repo.Did
	if cdn := v.s.config.AppViewCDNPattern; cdn != "" {
		for _, part := range []string{pattern, did, c} {
			cdn = strings.Replace(cdn, "%s", part, 1)
		}
		return quoteJSON(cdn), nil
	}
	return quoteJSON("https://" + v.s.config.Hostname + "/xrpc/com.atproto.sync.getBlob?did=" + did + "&cid=" + c), nil
}

// postViews makes a postView of each post.
func (v *localViewer) postViews(posts []localRecord) ([]json.RawMessage, error) {
	if len(posts) == 0 {
		return nil, nil
	}
	author, err := v.author()
	if err != nil {
		return nil, err
	}
	views, errs := make([]json.RawMessage, len(posts)), make([]error, len(posts))
	var wg sync.WaitGroup
	for i, post := range posts {
		wg.Go(func() { // a quote asks the AppView for the post it quotes
			// A panic here would end the process: only the request's own
			// goroutine is covered by the Recover middleware.
			defer func() {
				if r := recover(); r != nil {
					views[i], errs[i] = nil, fmt.Errorf("panic making a view of %s: %v\n%s", post.uri, r, debug.Stack())
				}
			}()
			views[i], errs[i] = v.postView(post, author)
		})
	}
	wg.Wait()
	return views, errors.Join(errs...)
}

func (v *localViewer) postView(post localRecord, author json.RawMessage) (json.RawMessage, error) {
	record, err := openObject(post.value)
	if err != nil {
		return nil, err
	}
	zero := json.RawMessage("0") // nobody can have seen the post yet
	view := jsonObject{
		{Name: "uri", Value: quoteJSON(post.uri)},
		{Name: "cid", Value: quoteJSON(post.cid)},
		{Name: "likeCount", Value: zero},
		{Name: "replyCount", Value: zero},
		{Name: "repostCount", Value: zero},
		{Name: "quoteCount", Value: zero},
		{Name: "author", Value: author},
		{Name: "record", Value: post.value},
	}
	if embed := record.Get("embed"); embed != nil {
		view0, err := v.embedView(embed)
		if err != nil {
			return nil, err
		}
		if view0 != nil {
			view.Set("embed", view0)
		}
	}
	view.Set("indexedAt", quoteJSON(post.indexedAt))
	return view.Encode(), nil
}

// embedView is the view of a post's embed, or nil if it is of a kind that has
// to wait for the AppView, such as video.
func (v *localViewer) embedView(raw json.RawMessage) (json.RawMessage, error) {
	embed, err := openObject(raw)
	if err != nil {
		return nil, err
	}
	switch typ, _ := embed.String("$type"); typ {
	case "app.bsky.embed.images":
		return v.imagesView(embed)
	case "app.bsky.embed.external":
		return v.externalView(embed)
	case "app.bsky.embed.record":
		return v.recordView(embed)
	case "app.bsky.embed.recordWithMedia":
		media, err := openObject(embed.Get("media"))
		if err != nil {
			return nil, err
		}
		var mediaView json.RawMessage
		switch typ, _ := media.String("$type"); typ {
		case "app.bsky.embed.images":
			mediaView, err = v.imagesView(media)
		case "app.bsky.embed.external":
			mediaView, err = v.externalView(media)
		default:
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		record, err := openObject(embed.Get("record"))
		if err != nil {
			return nil, err
		}
		recordView, err := v.recordView(record)
		if err != nil {
			return nil, err
		}
		return jsonObject{
			{Name: "$type", Value: quoteJSON("app.bsky.embed.recordWithMedia#view")},
			{Name: "record", Value: recordView},
			{Name: "media", Value: mediaView},
		}.Encode(), nil
	}
	return nil, nil
}

func (v *localViewer) imagesView(embed jsonObject) (json.RawMessage, error) {
	images, err := openArray(embed.Get("images"))
	if err != nil {
		return nil, err
	}
	for i := range images {
		image, err := openObject(images[i])
		if err != nil {
			return nil, err
		}
		view := jsonObject{}
		for _, size := range []struct{ name, pattern string }{{"thumb", "feed_thumbnail"}, {"fullsize", "feed_fullsize"}} {
			url, err := v.imageURL(size.pattern, image.Get("image"))
			if err != nil {
				return nil, err
			}
			view.Set(size.name, url)
		}
		for _, name := range []string{"aspectRatio", "alt"} {
			if value := image.Get(name); value != nil {
				view.Set(name, value)
			}
		}
		images[i] = view.Encode()
	}
	return jsonObject{
		{Name: "$type", Value: quoteJSON("app.bsky.embed.images#view")},
		{Name: "images", Value: encodeJSONArray(images)},
	}.Encode(), nil
}

func (v *localViewer) externalView(embed jsonObject) (json.RawMessage, error) {
	external, err := openObject(embed.Get("external"))
	if err != nil {
		return nil, err
	}
	view := jsonObject{}
	for _, name := range []string{"uri", "title", "description", "thumb"} {
		value := external.Get(name)
		if value != nil && name == "thumb" {
			if value, err = v.imageURL("feed_thumbnail", value); err != nil {
				return nil, err
			}
		}
		if value != nil {
			view.Set(name, value)
		}
	}
	return jsonObject{
		{Name: "$type", Value: quoteJSON("app.bsky.embed.external#view")},
		{Name: "external", Value: view.Encode()},
	}.Encode(), nil
}

// recordView is the view of a quoted record, which the AppView has.
func (v *localViewer) recordView(embed jsonObject) (json.RawMessage, error) {
	ref, err := openObject(embed.Get("record"))
	if err != nil {
		return nil, err
	}
	uri, ok := ref.String("uri")
	if !ok {
		return nil, errors.New("quoted record has no URI")
	}
	record, err := v.quotedRecord(uri)
	if err != nil {
		return nil, err
	}
	if record == nil {
		record = jsonObject{
			{Name: "$type", Value: quoteJSON("app.bsky.embed.record#viewNotFound")},
			{Name: "uri", Value: quoteJSON(uri)},
			{Name: "notFound", Value: json.RawMessage("true")},
		}
	}
	return jsonObject{
		{Name: "$type", Value: quoteJSON("app.bsky.embed.record#view")},
		{Name: "record", Value: record.Encode()},
	}.Encode(), nil
}

func (v *localViewer) quotedRecord(uri string) (jsonObject, error) {
	parsed, err := atmos.ParseATURI(uri)
	if err != nil {
		return nil, err
	}
	switch parsed.Collection() {
	case postCollection:
		body, err := v.query("app.bsky.feed.getPosts", url.Values{"uris": {uri}})
		if err != nil {
			return nil, err
		}
		posts, err := openArray(body.Get("posts"))
		if err != nil || len(posts) == 0 {
			return nil, err
		}
		post, err := openObject(posts[0])
		if err != nil {
			return nil, err
		}
		view := jsonObject{{Name: "$type", Value: quoteJSON("app.bsky.embed.record#viewRecord")}}
		for _, field := range []struct{ from, to string }{
			{"uri", "uri"}, {"cid", "cid"}, {"author", "author"}, {"record", "value"}, {"labels", "labels"}, {"embed", "embeds"}, {"indexedAt", "indexedAt"},
		} {
			value := post.Get(field.from)
			if value == nil {
				continue
			}
			if field.to == "embeds" {
				value = encodeJSONArray([]json.RawMessage{value})
			}
			view.Set(field.to, value)
		}
		return view, nil
	case "app.bsky.feed.generator":
		return v.quotedView("app.bsky.feed.getFeedGenerator", "feed", uri, "view", "app.bsky.feed.defs#generatorView")
	case "app.bsky.graph.list":
		return v.quotedView("app.bsky.graph.getList", "list", uri, "list", "app.bsky.graph.defs#listView")
	}
	return nil, nil
}

// quotedView asks for a view that can be embedded as it is.
func (v *localViewer) quotedView(method, param, uri, field, typ string) (jsonObject, error) {
	body, err := v.query(method, url.Values{param: {uri}})
	if err != nil {
		return nil, err
	}
	view, err := openObject(body.Get(field))
	if err != nil {
		return nil, err
	}
	view.Set("$type", quoteJSON(typ))
	return view, nil
}

// query asks the configured AppView something as the requester.
func (v *localViewer) query(method string, params url.Values) (jsonObject, error) {
	aud, _, _ := strings.Cut(v.s.config.FallbackProxy, "#")
	token, err := v.s.mintServiceToken(signerOf(v.repo), aud, method)
	if err != nil {
		return nil, err
	}
	body, err := v.s.queryAppView(v.e, method, params, token)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", method, err)
	}
	if body, err = jsonscan.Parse(body); err != nil {
		return nil, fmt.Errorf("%s: %w", method, err)
	}
	return openObject(body)
}

// insertPosts puts posts into a feed, which is sorted from new to old. One that
// is older than the whole feed belongs on a later page.
func (v *localViewer) insertPosts(feed []json.RawMessage, posts []localRecord) ([]json.RawMessage, error) {
	times := make([]string, len(feed)) // as far as they are known
	timeOf := func(i int) (string, error) {
		if times[i] != "" {
			return times[i], nil
		}
		item, err := openObject(feed[i])
		if err != nil {
			return "", err
		}
		post, err := openObject(item.Get("post"))
		if err != nil {
			return "", err
		}
		at, ok := post.String("indexedAt")
		if !ok || at == "" {
			return "", errors.New("post in feed has no indexedAt")
		}
		times[i] = at
		return at, nil
	}

	oldest := ""
	if len(feed) > 0 {
		var err error
		if oldest, err = timeOf(len(feed) - 1); err != nil {
			return nil, err
		}
	}
	posts = slices.DeleteFunc(slices.Clone(posts), func(p localRecord) bool { return p.indexedAt <= oldest })
	slices.Reverse(posts)
	views, err := v.postViews(posts)
	if err != nil {
		return nil, err
	}
	for n, post := range posts {
		at := len(feed)
		for i := range feed {
			t, err := timeOf(i)
			if err != nil {
				return nil, err
			}
			if t < post.indexedAt {
				at = i
				break
			}
		}
		feed = slices.Insert(feed, at, jsonObject{{Name: "post", Value: views[n]}}.Encode())
		times = slices.Insert(times, at, post.indexedAt)
	}
	return feed, nil
}

// editMember replaces the member at path in raw by what edit makes of it. With
// a nil result raw stays as it is.
func editMember(raw json.RawMessage, edit func(json.RawMessage) (json.RawMessage, error), path ...string) (json.RawMessage, error) {
	if len(path) == 0 {
		return edit(raw)
	}
	obj, err := openObject(raw)
	if err != nil {
		return nil, err
	}
	value := obj.Get(path[0])
	if value == nil {
		return nil, fmt.Errorf("no %q in the response", path[0])
	}
	edited, err := editMember(value, edit, path[1:]...)
	if err != nil || edited == nil {
		return nil, err
	}
	obj.Set(path[0], edited)
	return obj.Encode(), nil
}

// editItems replaces the elements of an array by what edit makes of them. With
// a nil result an element stays as it is.
func editItems(raw json.RawMessage, edit func(json.RawMessage) (json.RawMessage, error)) (json.RawMessage, error) {
	items, err := openArray(raw)
	if err != nil {
		return nil, err
	}
	if len(items) > maxMergedItems {
		return nil, errors.New("too many items in the response")
	}
	for i, item := range items {
		edited, err := edit(item)
		if err != nil {
			return nil, err
		}
		if edited != nil {
			items[i] = edited
		}
	}
	return encodeJSONArray(items), nil
}
