package server

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/haileyok/cocoon/internal/rawjson"
	"github.com/jcalabro/atmos"
)

const threadViewPost = "app.bsky.feed.defs#threadViewPost"

// replyRefs is where a post stands in a thread.
type replyRefs struct {
	Root struct {
		URI string `json:"uri"`
	} `json:"root"`
	Parent struct {
		URI string `json:"uri"`
	} `json:"parent"`
}

// replyOf returns a post record's reply, or nil if it isn't one.
func replyOf(record json.RawMessage) (*replyRefs, error) {
	var post struct {
		Reply *replyRefs `json:"reply"`
	}
	if err := json.Unmarshal(record, &post); err != nil {
		return nil, err
	}
	return post.Reply, nil
}

// threadReply is a local post in a thread.
type threadReply struct {
	post   localRecord
	parent string
	view   json.RawMessage
}

// threadReplies returns those of posts that are in the thread of the post uri,
// whose own root is root if it is a reply.
func (v *localViewer) threadReplies(posts []localRecord, uri, root string) ([]threadReply, error) {
	var replies []threadReply
	var in []localRecord
	for _, post := range posts {
		reply, err := replyOf(post.value)
		if err != nil {
			return nil, err
		}
		if reply != nil && reply.Root.URI != "" && (reply.Root.URI == uri || reply.Root.URI == root) {
			replies = append(replies, threadReply{post: post, parent: reply.Parent.URI})
			in = append(in, post)
		}
	}
	views, err := v.postViews(in)
	if err != nil {
		return nil, err
	}
	for i := range replies {
		replies[i].view = views[i]
	}
	return replies, nil
}

// renderReplies returns the threadViewPosts of the replies to parent, newest
// first, with the replies to them. replies is sorted from old to new.
func renderReplies(replies []threadReply, parent string) []json.RawMessage {
	var views []json.RawMessage
	for i, reply := range replies {
		if reply.parent == parent {
			views = append(views, renderThreadPost(reply.view, renderReplies(replies[i+1:], reply.post.uri)).Encode())
		}
	}
	slices.Reverse(views)
	return views
}

func renderThreadPost(view json.RawMessage, replies []json.RawMessage) rawjson.Object {
	post := rawjson.Object{
		{Name: "$type", Value: rawjson.Quote(threadViewPost)},
		{Name: "post", Value: view},
	}
	if len(replies) > 0 {
		post.Set("replies", rawjson.EncodeArray(replies))
	}
	return post
}

func mergeThread(v *localViewer, body []byte, local *localRecords) ([]byte, error) {
	scan := threadScan{body: body, d: jsontext.NewDecoder(bytes.NewBuffer(body), jsontext.AllowDuplicateNames(true)), parents: map[string]bool{}}
	for _, post := range local.posts {
		reply, err := replyOf(post.value)
		if err != nil {
			return nil, err
		}
		if reply != nil {
			scan.parents[reply.Parent.URI] = true
		}
	}
	if len(scan.parents) == 0 {
		return nil, nil
	}
	if err := scan.response(); err != nil {
		return nil, err
	}
	if scan.root == nil || len(scan.found) == 0 {
		return nil, nil
	}
	root, err := rawjson.ParseObject(scan.root)
	if err != nil {
		return nil, err
	}
	uri, _ := root.String("uri")
	rootReply, err := replyOf(root.Get("record"))
	if err != nil {
		return nil, err
	}
	above := ""
	if rootReply != nil {
		above = rootReply.Root.URI
	}
	replies, err := v.threadReplies(local.posts, uri, above)
	if err != nil || len(replies) == 0 {
		return nil, err
	}

	slices.SortFunc(scan.found, func(a, b threadPlace) int { return int(a.at - b.at) })
	var merged []byte
	done := int64(0)
	for _, place := range scan.found {
		views := renderReplies(replies, place.uri)
		if len(views) == 0 || !scan.parents[place.uri] {
			continue
		}
		delete(scan.parents, place.uri) // a post is in a thread only once
		merged = append(merged, body[done:place.at]...)
		done = place.at
		list := rawjson.EncodeArray(views)
		switch place.replies {
		case noReplies:
			merged = append(append(merged, `,"replies":`...), list...)
		case emptyReplies:
			merged = append(merged, list[1:len(list)-1]...)
		case someReplies:
			merged = append(append(merged, list[1:len(list)-1]...), ',')
		}
	}
	if merged == nil {
		return nil, nil
	}
	return append(merged, body[done:]...), nil
}

// threadPlace is where replies to a post of a thread can be added.
type threadPlace struct {
	uri string
	at  int64 // the offset of its first reply, or of the end of its object
	// replies says what is at that offset.
	replies int
}

const (
	noReplies = iota
	emptyReplies
	someReplies
)

// threadScan finds posts in a getPostThread answer in one pass, however deep
// its replies are nested.
type threadScan struct {
	body    []byte
	d       *jsontext.Decoder
	parents map[string]bool // URIs to look for
	root    json.RawMessage // the postView the thread starts with
	found   []threadPlace
}

func (t *threadScan) response() error {
	if err := t.object(func(name string) (bool, error) {
		if name != "thread" || t.d.PeekKind() != '{' {
			return false, nil
		}
		if t.root != nil {
			return false, errors.New("thread is repeated")
		}
		return true, t.view(true)
	}); err != nil {
		return err
	}
	if _, err := t.d.ReadToken(); err != io.EOF {
		return errors.New("unexpected data after the JSON value")
	}
	return nil
}

// object reads an object and calls member for each name in it. member returns
// false if it has not read the value.
func (t *threadScan) object(member func(name string) (bool, error)) error {
	if token, err := t.d.ReadToken(); err != nil {
		return err
	} else if token.Kind() != '{' {
		return fmt.Errorf("unexpected JSON %s", token.Kind())
	}
	for t.d.PeekKind() != '}' {
		token, err := t.d.ReadToken()
		if err != nil {
			return err
		}
		read, err := member(token.String())
		if err != nil {
			return err
		}
		if !read {
			if err := t.d.SkipValue(); err != nil {
				return err
			}
		}
	}
	_, err := t.d.ReadToken()
	return err
}

// view reads one element of a thread: a threadViewPost or a placeholder.
func (t *threadScan) view(root bool) error {
	before := len(t.found)
	place := threadPlace{replies: noReplies}
	var typ, post json.RawMessage
	// read reads a value that must not be there already.
	read := func(into *json.RawMessage) (bool, error) {
		if *into != nil {
			return false, errors.New("thread has a repeated name")
		}
		value, err := t.d.ReadValue()
		if err != nil {
			return false, err
		}
		end := t.d.InputOffset()
		*into = t.body[end-int64(len(value)) : end]
		return true, nil
	}
	err := t.object(func(name string) (bool, error) {
		switch name {
		case "$type":
			return read(&typ)
		case "post":
			return read(&post)
		case "replies":
			if place.at != 0 {
				return false, errors.New("thread has a repeated name")
			}
			return true, t.replies(&place)
		}
		return false, nil
	})
	if err != nil {
		return err
	}
	if typ, _ := rawjson.String(typ); typ != threadViewPost {
		t.found = t.found[:before]
		return nil
	}
	if post == nil {
		return errors.New("thread has no post")
	}
	if root {
		t.root = post
	}
	view, err := rawjson.ParseObject(post)
	if err != nil {
		return err
	}
	place.uri, _ = view.String("uri")
	if t.parents[place.uri] {
		if place.replies == noReplies {
			place.at = t.d.InputOffset() - 1
		}
		t.found = append(t.found, place)
	}
	return nil
}

func (t *threadScan) replies(place *threadPlace) error {
	if token, err := t.d.ReadToken(); err != nil {
		return err
	} else if token.Kind() != '[' {
		return errors.New("replies are not an array")
	}
	place.at, place.replies = t.d.InputOffset(), emptyReplies
	for t.d.PeekKind() != ']' {
		place.replies = someReplies
		if t.d.PeekKind() == '{' {
			if err := t.view(false); err != nil {
				return err
			}
		} else if err := t.d.SkipValue(); err != nil {
			return err
		}
	}
	_, err := t.d.ReadToken()
	return err
}

// missingThread makes the thread of a post that the requester just wrote. What
// is above it comes from the AppView.
func missingThread(v *localViewer, local *localRecords) ([]byte, error) {
	query := v.e.QueryParams()
	uri, err := atmos.ParseATURI(query.Get("uri"))
	if err != nil {
		return nil, nil
	}
	did := v.repo.Repo.Did
	if authority := uri.Authority().String(); authority != did && !strings.EqualFold(authority, v.repo.Handle) {
		return nil, nil
	}
	i := slices.IndexFunc(local.posts, func(p localRecord) bool {
		return p.uri == "at://"+did+"/"+uri.Collection().String()+"/"+uri.RecordKey().String()
	})
	if i < 0 {
		return nil, nil
	}
	post := local.posts[i]
	reply, err := replyOf(post.value)
	if err != nil {
		return nil, err
	}
	root := ""
	if reply != nil {
		root = reply.Root.URI
	}
	view, err := v.postViews(local.posts[i : i+1])
	if err != nil {
		return nil, err
	}
	rest, err := v.threadReplies(slices.Delete(slices.Clone(local.posts), i, i+1), post.uri, root)
	if err != nil {
		return nil, err
	}
	thread := renderThreadPost(view[0], renderReplies(rest, post.uri))
	if reply != nil && reply.Parent.URI != "" {
		if height, err := strconv.Atoi(query.Get("parentHeight")); err != nil || height < 0 {
			query.Set("parentHeight", "80") // the lexicon's default
		}
		above, err := v.query("app.bsky.feed.getPostThread", url.Values{
			"uri": {reply.Parent.URI}, "parentHeight": {query.Get("parentHeight")}, "depth": {"0"},
		})
		if err != nil {
			v.s.logMergeFailure(v.e, err) // the post is better than nothing
		} else if parent := above.Get("thread"); parent != nil {
			thread.Set("parent", parent)
		}
	}
	return rawjson.Object{{Name: "thread", Value: thread.Encode()}}.Encode(), nil
}
