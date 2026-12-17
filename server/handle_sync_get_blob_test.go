package server

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos/cbor"
)

// publishBlob uploads data as contentType and refers to it in a record.
func publishBlob(t *testing.T, s *Server, acct *testAccount, data, contentType string) cbor.CID {
	t.Helper()
	session, err := s.createSession(t.Context(), &mustRepoActor(t, s, acct.Did).Repo)
	if err != nil {
		t.Fatal(err)
	}
	w := serve(s, http.MethodPost, "/xrpc/com.atproto.repo.uploadBlob", data,
		map[string]string{"Authorization": "Bearer " + session.AccessToken, "Content-Type": contentType})
	if w.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", w.Code, w.Body)
	}
	c := cbor.ComputeCID(cbor.CodecRaw, []byte(data))
	rec := MarshalableMap{"$type": "com.example.file", "file": lexdata.Blob{Ref: lexdata.CIDLink(c), MimeType: contentType, Size: int64(len(data))}}
	mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: "com.example.file", Record: &rec})
	return c
}

// getBlob sends the type a file was uploaded with, and the charset that the
// reference adds to text. Files that a browser could
// run as a page of this origin, which is where accounts sign in, get the
// headers that stop it, and so do all others.
func TestGetBlobTypeCannotRunHere(t *testing.T) {
	const script = `<script>fetch("/account")</script>`
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		for contentType, file := range map[string]struct{ data, charset string }{
			"text/html":              {"<!doctype html><title>x</title>" + script, "; charset=utf-8"},
			"TEXT/HTML":              {script, ""},
			"image/svg+xml":          {`<svg xmlns="http://www.w3.org/2000/svg">` + script + `</svg>`, ""},
			"application/xhtml+xml":  {`<html xmlns="http://www.w3.org/1999/xhtml">` + script + `</html>`, ""},
			"text/javascript":        {"alert(1)", "; charset=utf-8"},
			"application/javascript": {"alert(2)", "; charset=utf-8"},
			"application/json":       {"{}", "; charset=utf-8"},
			"text/plain":             {"plain text", "; charset=utf-8"},
			"application/x-whatever": {"\x01\x02\x03", ""},
		} {
			data := file.data
			c := publishBlob(t, s, acct, data, contentType)
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				w := serve(s, method, "/xrpc/com.atproto.sync.getBlob?did="+acct.Did+"&cid="+c.String(), "", nil)
				want := data
				if method == http.MethodHead {
					want = ""
				}
				if w.Code != http.StatusOK || w.Body.String() != want {
					t.Errorf("%s %s: %d %q", method, contentType, w.Code, w.Body)
				}
				for name, value := range map[string]string{
					"Content-Type":            contentType + file.charset,
					"Content-Length":          fmt.Sprint(len(data)),
					"X-Content-Type-Options":  "nosniff",
					"Content-Disposition":     `attachment; filename="` + c.String() + `"`,
					"Content-Security-Policy": "default-src 'none'; sandbox",
				} {
					if got := w.Header().Values(name); len(got) != 1 || got[0] != value {
						t.Errorf("%s %s: %s = %q, want %q", method, contentType, name, got, value)
					}
				}
			}
		}
	})
}

// A blob kept in many parts comes back whole, with its length, also from before
// sizes and types were recorded.
func TestGetBlobLarge(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		data := strings.Repeat("0123456789abcdef", 1<<16) + "end"
		c := publishBlob(t, s, acct, data, "application/x-large")
		check := func(contentType string) {
			t.Helper()
			w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getBlob?did="+acct.Did+"&cid="+c.String(), "", nil)
			if w.Code != http.StatusOK || w.Body.String() != data {
				t.Fatalf("%d, %d bytes, want %d", w.Code, w.Body.Len(), len(data))
			}
			if w.Header().Get("Content-Length") != fmt.Sprint(len(data)) || w.Header().Get("Content-Type") != contentType {
				t.Fatalf("headers: %v", w.Header())
			}
		}
		check("application/x-large")
		if err := s.db.Exec(t.Context(), "UPDATE blobs SET size = NULL, mime_type = NULL", nil).Error; err != nil {
			t.Fatal(err)
		}
		check("application/octet-stream")
	})
}

// A blob freed between its lookup and the read of its bytes is not found. No
// parts alone would look like an empty file.
func TestGetBlobFreedBeforeItIsRead(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		c := publishBlob(t, s, acct, "gone soon", "text/plain")
		blob, err := s.getPublicBlob(t.Context(), acct.Did, cidutil.KeyOf(c), false)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.db.Exec(t.Context(), "DELETE FROM blob_parts", nil).Error; err != nil {
			t.Fatal(err)
		}
		if err := s.db.Exec(t.Context(), "DELETE FROM blobs", nil).Error; err != nil {
			t.Fatal(err)
		}
		if err := s.writeStoredBlob(t.Context(), io.Discard, blob.ID); !errors.Is(err, errBlobNotFound) {
			t.Fatalf("reading it: %v", err)
		}
		w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getBlob?did="+acct.Did+"&cid="+c.String(), "", nil)
		if w.Code != http.StatusBadRequest || errorName(w) != "BlobNotFound" || w.Header().Get("Content-Disposition") != "" {
			t.Fatalf("%d %s %v", w.Code, w.Body, w.Header())
		}
	})
}

// A download from S3 that breaks off must not look complete, also when the
// size to expect is not known. A file that is missing there is not found.
func TestGetBlobS3Failures(t *testing.T) {
	isolateAWSEnv(t)
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		c := publishBlob(t, s, acct, "a file", "text/plain")
		missing := false
		bucket := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if missing {
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `<Error><Code>NoSuchKey</Code></Error>`)
				return
			}
			w.Header().Set("Content-Length", "1000000")
			_, _ = io.WriteString(w, strings.Repeat("x", 500000))
		}))
		defer bucket.Close()
		s.s3Config = &S3Config{BlobstoreEnabled: true, Endpoint: bucket.URL, Bucket: "bucket", Region: "test", AccessKey: "test", SecretKey: "test"}
		if err := s.db.Client().Model(&models.Blob{}).Where("did = ?", acct.Did).Updates(map[string]any{"storage": "s3", "size": nil}).Error; err != nil {
			t.Fatal(err)
		}
		if err := s.db.Exec(t.Context(), "DELETE FROM blob_parts", nil).Error; err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(s.echo)
		defer srv.Close()
		target := srv.URL + "/xrpc/com.atproto.sync.getBlob?did=" + acct.Did + "&cid=" + c.String()
		res, err := http.Get(target)
		if err != nil {
			t.Fatal(err)
		}
		n, err := io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusOK || err == nil {
			t.Fatalf("status %d, %d bytes, then %v; want a transfer that breaks", res.StatusCode, n, err)
		}

		missing = true
		w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getBlob?did="+acct.Did+"&cid="+c.String(), "", nil)
		if w.Code != http.StatusBadRequest || errorName(w) != "BlobNotFound" {
			t.Fatalf("missing from the bucket: %d %s", w.Code, w.Body)
		}
		// A HEAD is answered without the bucket.
		if w := serve(s, http.MethodHead, "/xrpc/com.atproto.sync.getBlob?did="+acct.Did+"&cid="+c.String(), "", nil); w.Code != http.StatusOK {
			t.Fatalf("HEAD: %d", w.Code)
		}
	})
}
