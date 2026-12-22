package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jcalabro/atmos/cbor"
	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zlib"
)

func zipped(t *testing.T, newWriter func(io.Writer) io.WriteCloser, content string) string {
	t.Helper()
	var b bytes.Buffer
	z := newWriter(&b)
	if _, err := z.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// TestUploadBlobAnswers sends uploads through the whole route.
func TestUploadBlobAnswers(t *testing.T) {
	const (
		video  = "\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2"
		text   = "some text"
		limit  = 1000
		plain  = "text/plain"
		binary = "application/octet-stream"
	)
	inGzip := func(w io.Writer) io.WriteCloser { return gzip.NewWriter(w) }
	inZlib := func(w io.Writer) io.WriteCloser { return zlib.NewWriter(w) }
	gzipText := zipped(t, inGzip, text)
	header := func(kv ...string) http.Header {
		h := http.Header{}
		for i := 0; i < len(kv); i += 2 {
			h.Add(kv[i], kv[i+1])
		}
		return h
	}

	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		s.config.BlobUploadLimit = limit
		session, err := s.createSession(t.Context(), &mustRepoActor(t, s, acct.Did).Repo)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name    string
			headers http.Header
			body    string
			noBody  bool
			chunked bool
			// either the stored file and its type, or an error
			file, mime string
			status     int
			err        string
		}{
			{name: "declared type", headers: header("Content-Type", plain), body: text, file: text, mime: plain},
			{name: "empty file", headers: header("Content-Type", plain), file: "", mime: plain},
			{name: "any type", headers: header("Content-Type", "*/*"), body: "any", file: "any", mime: "*/*"},
			{name: "type found in the content", headers: header("Content-Type", binary), body: video, file: video, mime: "video/mp4"},
			{name: "type found, none given", headers: header("Content-Type", "*/*"), body: video + "2", file: video + "2", mime: "video/mp4"},
			{name: "no type", headers: header(), body: text, status: 400, err: "InvalidRequest: Request encoding (Content-Type) required but not provided"},
			{name: "no body", headers: header("Content-Type", plain), noBody: true, status: 400, err: "InvalidRequest: A request body is expected but none was provided"},

			{name: "at the limit", headers: header("Content-Type", plain), body: strings.Repeat("a", limit), file: strings.Repeat("a", limit), mime: plain},
			{name: "over the limit", headers: header("Content-Type", plain), body: strings.Repeat("a", limit+1), status: 413, err: "PayloadTooLarge: request entity too large"},
			{name: "over the limit, length unknown", headers: header("Content-Type", plain), body: strings.Repeat("a", limit+1), chunked: true, status: 413, err: "PayloadTooLarge: request entity too large"},
			{name: "over the limit once decoded", headers: header("Content-Type", plain, "Content-Encoding", "gzip"), body: zipped(t, inGzip, strings.Repeat("a", limit+1)), status: 413, err: "PayloadTooLarge: request entity too large"},

			{name: "gzip", headers: header("Content-Type", plain, "Content-Encoding", "GZIP"), body: gzipText, file: text, mime: plain},
			{name: "gzip, length unknown", headers: header("Content-Type", plain, "Content-Encoding", "x-gzip"), body: gzipText, chunked: true, file: text, mime: plain},
			{name: "deflate", headers: header("Content-Type", plain, "Content-Encoding", "deflate"), body: zipped(t, inZlib, text), file: text, mime: plain},
			{name: "identity", headers: header("Content-Type", plain, "Content-Encoding", "identity"), body: gzipText, file: gzipText, mime: "application/gzip"},
			{name: "not gzip", headers: header("Content-Type", plain, "Content-Encoding", "gzip"), body: text, status: 400, err: "InvalidRequest: could not read the request body"},
			{name: "half a gzip", headers: header("Content-Type", plain, "Content-Encoding", "gzip"), body: gzipText[:len(gzipText)-6], status: 400, err: "InvalidRequest: could not read the request body"},
			{name: "unknown encoding", headers: header("Content-Type", plain, "Content-Encoding", "zstd"), body: text, status: 415, err: "UnsupportedMediaType: unsupported content-encoding"},
			{name: "gzip, named twice", headers: header("Content-Type", plain, "Content-Encoding", "gzip", "Content-Encoding", "gzip"), body: gzipText, status: 415, err: "UnsupportedMediaType: unsupported content-encoding"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var before int64
				if err := s.db.Raw(t.Context(), "SELECT COUNT(*) FROM blobs", nil).Scan(&before).Error; err != nil {
					t.Fatal(err)
				}
				r := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.repo.uploadBlob", strings.NewReader(tc.body))
				r.Header = tc.headers.Clone()
				r.Header.Set("Authorization", "Bearer "+session.AccessToken)
				if !tc.noBody {
					r.Header.Set("Content-Length", "x") // httptest leaves it out; net/http does not
				}
				if tc.chunked {
					r.ContentLength, r.TransferEncoding = -1, []string{"chunked"}
					r.Header.Del("Content-Length")
				}
				w := httptest.NewRecorder()
				s.echo.ServeHTTP(w, r)

				if tc.status != 0 {
					var got struct{ Error, Message string }
					if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != tc.status || got.Error+": "+got.Message != tc.err {
						t.Fatalf("%d %s, want %d %s", w.Code, w.Body, tc.status, tc.err)
					}
					var after int64
					if err := s.db.Raw(t.Context(), "SELECT COUNT(*) FROM blobs", nil).Scan(&after).Error; err != nil || after != before {
						t.Fatalf("%d blobs, had %d (%v)", after, before, err)
					}
					return
				}
				c := cbor.ComputeCID(cbor.CodecRaw, []byte(tc.file))
				want := uploadBlobResponse(c, tc.mime, int64(len(tc.file)))
				var got ComAtprotoRepoUploadBlobResponse
				if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 || got != want {
					t.Fatalf("%d %s, want %+v", w.Code, w.Body, want)
				}
				var parts [][]byte
				if err := s.db.Raw(t.Context(), "SELECT p.data FROM blobs b JOIN blob_parts p ON p.blob_id = b.id WHERE b.did = ? AND b.cid = ? ORDER BY p.idx", nil, acct.Did, c.Bytes()).Scan(&parts).Error; err != nil {
					t.Fatal(err)
				}
				if stored := bytes.Join(parts, nil); string(stored) != tc.file {
					t.Fatalf("stored %q, want %q", stored, tc.file)
				}
			})
		}
	})
}
