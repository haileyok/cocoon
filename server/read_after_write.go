package server

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/jsonscan"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

// After a write it takes a while until the AppView has the record, and an app
// that asks for its user's profile or timeline in the meantime would not see
// what it just wrote. Such answers say up to which commit the AppView has
// followed the account. If it is behind, what is missing is merged in, as the
// reference PDS does in src/read-after-write.

// readAfterWrite is a method whose answer the requester's own records are
// merged into.
type readAfterWrite struct {
	// brackets is whether parameters can be written as bracketParams says.
	brackets bool
	// profile and posts say which records the answer can show.
	profile, posts bool
	// merge returns body, the AppView's answer, with the local records in it,
	// or nil if it stays as it is. body is valid JSON, and must not be changed.
	merge func(v *localViewer, body []byte, local *localRecords) ([]byte, error)
	// missing, if set, makes an answer from local records when the AppView's is
	// that it doesn't have what was asked for, or returns nil if they don't
	// have it either.
	missing func(v *localViewer, local *localRecords) ([]byte, error)
}

var readAfterWrites = map[string]readAfterWrite{
	"app.bsky.actor.getProfile":   {profile: true, merge: mergeProfile},
	"app.bsky.actor.getProfiles":  {brackets: true, profile: true, merge: mergeProfiles},
	"app.bsky.feed.getTimeline":   {brackets: true, posts: true, merge: mergeTimeline},
	"app.bsky.feed.getAuthorFeed": {profile: true, posts: true, merge: mergeAuthorFeed},
	"app.bsky.feed.getActorLikes": {profile: true, merge: mergeActorLikes},
	"app.bsky.feed.getPostThread": {brackets: true, posts: true, merge: mergeThread, missing: missingThread},
}

var bracketedName = regexp.MustCompile(`^([^\[]*)\[[0-9]*\]$`)

// bracketParams accepts a parameter that is written as some frameworks write
// arrays, actors[]= or actors[0]=, for which the reference makes an exception on
// three methods (paramsParseLoose).
func bracketParams(next echo.HandlerFunc) echo.HandlerFunc {
	return func(e echo.Context) error {
		query := e.Request().URL.RawQuery
		if !strings.ContainsAny(query, "]%") {
			return next(e)
		}
		var plain, bracketed []string
		for pair := range strings.SplitSeq(query, "&") {
			name, value, _ := strings.Cut(pair, "=")
			name, _ = url.QueryUnescape(name)
			if m := bracketedName.FindStringSubmatch(name); m != nil {
				bracketed = append(bracketed, url.QueryEscape(m[1])+"="+value)
			} else {
				plain = append(plain, pair)
			}
		}
		if bracketed != nil {
			r := *e.Request()
			u := *r.URL
			u.RawQuery = strings.Join(append(plain, bracketed...), "&")
			r.URL = &u
			e.SetRequest(&r)
		}
		return next(e)
	}
}

func refuseBody(next echo.HandlerFunc) echo.HandlerFunc {
	return func(e echo.Context) error {
		if err := xrpc.CheckNoBody(e.Request()); err != nil {
			return xrpc.Write(e, err)
		}
		return next(e)
	}
}

func (s *Server) handleReadAfterWrite(e echo.Context) error {
	if s.config.FallbackProxy == "" {
		return s.handleProxy(e) // as the reference does without an AppView
	}
	method, target, ok, err := s.authorizeProxy(e)
	if !ok {
		return err
	}
	rule := readAfterWrites[method]
	// The answer may have to be decoded here, so ask for what we can decode.
	encoding := "identity"
	if acceptsGzip(e.Request().Header.Get("Accept-Encoding")) {
		encoding = "gzip"
	}
	repo := e.Get("repo").(*models.RepoActor)
	resp, err := s.openUpstream(e, target, target.did, method, encoding)
	if err != nil {
		var failed *proxyError
		if rule.missing != nil && errors.As(err, &failed) && failed.header != nil && failed.name == "NotFound" {
			local := s.localRecordsFor(e, repo, failed.header)
			body, missingErr := rule.missing(s.newLocalViewer(e, repo, local), local)
			if body != nil {
				return writeMerged(e, body, encoding, local)
			}
			if missingErr != nil {
				err = missingErr
			}
		}
		return s.writeProxyError(e, err)
	}
	defer resp.Body.Close()

	contentType := resp.Header.Get("Content-Type")
	if resp.StatusCode != http.StatusOK || (contentType != "" && !jsonContentType.MatchString(contentType)) {
		return passThrough(e, resp)
	}
	local := s.localRecordsFor(e, repo, resp.Header)
	if local.profile == nil && len(local.posts) == 0 {
		return passThrough(e, resp)
	}
	if (local.profile == nil || !rule.profile) && (len(local.posts) == 0 || !rule.posts) {
		// None of them belongs here, so there is no need to look at the body.
		resp.Header.Del("Atproto-Repo-Rev")
		resp.Header.Del("Atproto-Content-Labelers")
		setUpstreamLag(e, local)
		return passThrough(e, resp)
	}

	body, err := readUpstreamBody(resp)
	if err == nil {
		var merged []byte
		merged, err = rule.merge(s.newLocalViewer(e, repo, local), body, local)
		if err == nil {
			if merged == nil {
				merged = body
			}
			if resp.Header.Get("Content-Encoding") == "" {
				encoding = "identity" // the AppView found it too small to compress
			}
			return writeMerged(e, merged, encoding, local)
		}
	}
	s.logMergeFailure(e, err)
	return passThrough(e, resp)
}

// localRecordsFor returns what the requester wrote since the commit up to which
// an AppView has followed them, going by the header of its answer. It is empty
// when that is unknown. In the usual case that the AppView is up to date, this
// costs nothing.
func (s *Server) localRecordsFor(e echo.Context, repo *models.RepoActor, header http.Header) *localRecords {
	rev := header.Get("Atproto-Repo-Rev")
	if rev == "" || rev >= repo.Rev {
		return &localRecords{}
	}
	local, err := s.recordsSince(e.Request().Context(), repo.Repo.Did, rev)
	if err != nil {
		s.logMergeFailure(e, err)
		return &localRecords{}
	}
	return local
}

func (s *Server) logMergeFailure(e echo.Context, err error) {
	s.logger.Warn("could not merge new records into the AppView's answer", "name", "proxy", "path", e.Request().URL.Path, "error", err)
}

// readUpstreamBody reads and decodes a response's whole body. Whether it
// succeeds or not, resp.Body is as it was before and can still be passed on.
func readUpstreamBody(resp *http.Response) ([]byte, error) {
	upstream := resp.Body
	raw, err := io.ReadAll(io.LimitReader(upstream, maxUpstreamResponseBytes+1))
	rest := io.Reader(upstream)
	if err != nil {
		rest = failingReader{err}
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(raw), rest), upstream}
	if err != nil {
		return nil, err
	}
	if len(raw) > maxUpstreamResponseBytes {
		return nil, errors.New("response too large")
	}
	body, known := decodeUpstreamBody(raw, resp.Header.Get("Content-Encoding"), maxUpstreamResponseBytes)
	if !known {
		return nil, errors.New("response can't be decoded")
	}
	return jsonscan.Parse(body)
}

type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

// setUpstreamLag says how far behind the AppView is. The answer then doesn't
// have the AppView's Atproto-Repo-Rev, as it isn't that of one commit.
func setUpstreamLag(e echo.Context, local *localRecords) {
	e.Response().Header().Set("Atproto-Upstream-Lag", strconv.FormatInt(local.lag(time.Now()).Milliseconds(), 10))
}

// writeMerged answers with a body made here, in an encoding the client accepts.
func writeMerged(e echo.Context, body []byte, encoding string, local *localRecords) error {
	setUpstreamLag(e, local)
	if encoding == "gzip" {
		var compressed bytes.Buffer
		z, _ := gzip.NewWriterLevel(&compressed, gzip.BestSpeed)
		_, _ = z.Write(body) // neither fails on a bytes.Buffer
		_ = z.Close()
		e.Response().Header().Set("Content-Encoding", "gzip")
		body = compressed.Bytes()
	}
	return e.Blob(http.StatusOK, "application/json; charset=utf-8", body)
}

// acceptsGzip reports whether an Accept-Encoding header allows gzip.
func acceptsGzip(header string) bool {
	accepted := false
	for part := range strings.SplitSeq(header, ",") {
		coding, params, _ := strings.Cut(part, ";")
		coding = strings.ToLower(strings.TrimSpace(coding))
		if coding != "gzip" && coding != "*" {
			continue
		}
		allowed := true
		if _, q, ok := strings.Cut(params, "="); ok {
			weight, err := strconv.ParseFloat(strings.TrimSpace(q), 64)
			allowed = err == nil && weight > 0
		}
		if coding == "gzip" {
			return allowed
		}
		accepted = allowed
	}
	return accepted
}

func mergeProfile(v *localViewer, body []byte, local *localRecords) ([]byte, error) {
	return v.updateOwn(body, local, "displayName", "avatar", "description", "banner")
}

// updateOwn updates a view of an account, if it is the requester, from their
// new profile. It returns nil if not.
func (v *localViewer) updateOwn(view json.RawMessage, local *localRecords, fields ...string) (json.RawMessage, error) {
	obj, err := openObject(view)
	if err != nil {
		return nil, err
	}
	did, ok := obj.String("did")
	if !ok {
		return nil, errors.New("profile has no DID")
	}
	if did != v.repo.Repo.Did {
		return nil, nil
	}
	if err := v.updateProfile(&obj, local.profile.value, fields...); err != nil {
		return nil, err
	}
	return obj.Encode(), nil
}

func mergeProfiles(v *localViewer, body []byte, local *localRecords) ([]byte, error) {
	return editMember(body, func(profiles json.RawMessage) (json.RawMessage, error) {
		return editItems(profiles, func(profile json.RawMessage) (json.RawMessage, error) {
			return mergeProfile(v, profile, local)
		})
	}, "profiles")
}

func mergeTimeline(v *localViewer, body []byte, local *localRecords) ([]byte, error) {
	return editMember(body, func(raw json.RawMessage) (json.RawMessage, error) {
		return v.insertIntoFeed(raw, local)
	}, "feed")
}

func (v *localViewer) insertIntoFeed(raw json.RawMessage, local *localRecords) (json.RawMessage, error) {
	feed, err := openArray(raw)
	if err != nil {
		return nil, err
	}
	if feed, err = v.insertPosts(feed, local.posts); err != nil {
		return nil, err
	}
	return encodeJSONArray(feed), nil
}

// mergeAuthorFeed changes the feed only if it is the requester's own.
func mergeAuthorFeed(v *localViewer, body []byte, local *localRecords) ([]byte, error) {
	return editMember(body, func(raw json.RawMessage) (json.RawMessage, error) {
		feed, err := openArray(raw)
		if err != nil || len(feed) == 0 {
			return nil, err
		}
		var first struct {
			Post struct {
				Author struct {
					DID string `json:"did"`
				} `json:"author"`
			} `json:"post"`
			Reason *struct {
				Type string `json:"$type"`
				By   struct {
					DID string `json:"did"`
				} `json:"by"`
			} `json:"reason"`
		}
		if err := json.Unmarshal(feed[0], &first); err != nil {
			return nil, err
		}
		owner := first.Post.Author.DID
		if first.Reason != nil {
			owner = ""
			if first.Reason.Type == "app.bsky.feed.defs#reasonRepost" {
				owner = first.Reason.By.DID
			}
		}
		if owner != v.repo.Repo.Did {
			return nil, nil
		}
		if local.profile != nil {
			if raw, err = v.updateAuthors(raw, local); err != nil {
				return nil, err
			}
		}
		return v.insertIntoFeed(raw, local)
	}, "feed")
}

func mergeActorLikes(v *localViewer, body []byte, local *localRecords) ([]byte, error) {
	return editMember(body, func(raw json.RawMessage) (json.RawMessage, error) {
		return v.updateAuthors(raw, local)
	}, "feed")
}

// updateAuthors updates the requester's name and picture on their posts in a
// feed.
func (v *localViewer) updateAuthors(feed json.RawMessage, local *localRecords) (json.RawMessage, error) {
	return editItems(feed, func(item json.RawMessage) (json.RawMessage, error) {
		return editMember(item, func(author json.RawMessage) (json.RawMessage, error) {
			return v.updateOwn(author, local, "displayName", "avatar")
		}, "post", "author")
	})
}
