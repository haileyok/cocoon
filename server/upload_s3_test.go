package server

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"gorm.io/gorm"
)

// An upload that goes to S3 takes memory for as long as the PUT needs, up to a megabyte
// and while uploads and slow downloads have less than half of theirs. Then it takes a
// temporary file. S3 gets the same bytes and hashes either way.
func TestUploadToS3Memory(t *testing.T) {
	isolateAWSEnv(t)
	const chunk = readAheadChunkSize
	missing := filepath.Join(t.TempDir(), "missing")
	s := newTestServer(t)
	s.repoman = NewRepoMan(s)
	repo := mustRepoActor(t, s, s.createTestAccount(t, "s3memory.pds.test").Did)
	var got []byte
	var header http.Header
	var memory int64
	puts, refuse := 0, 0
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		memory = s.readAheads.memory.Load()
		puts++
		var err error
		if got, err = io.ReadAll(r.Body); err != nil {
			t.Error(err)
		}
		header = r.Header.Clone()
		if puts <= refuse {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer endpoint.Close()
	s.s3Config = &S3Config{BlobstoreEnabled: true, Bucket: "uploads", Region: "us-east-1", Endpoint: endpoint.URL, AccessKey: "test", SecretKey: "test"}
	if err := watched(s.db.Client()).Callback().Row().Before("gorm:row").Register("memory", func(tx *gorm.DB) {
		if n := s.readAheads.memory.Load(); n != 0 && strings.HasPrefix(tx.Statement.SQL.String(), "INSERT INTO blobs ") {
			t.Errorf("%d bytes still in memory for the database", n)
		}
	}); err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct {
		name       string
		size, room int64
		undeclared bool
		file       bool
		memory     int64 // during the PUT
		refuse     int   // how many PUTs fail first
	}{
		{name: "empty, of unknown length", room: 8 * chunk, undeclared: true},
		{name: "small", size: 1000, room: 2 * chunk, memory: chunk},
		{name: "two chunks", size: 2 * chunk, room: 4 * chunk, memory: 2 * chunk},
		{name: "a megabyte", size: uploadMemory, room: 8 * chunk, memory: 4 * chunk},
		{name: "a megabyte, of unknown length", size: uploadMemory, room: 8 * chunk, undeclared: true, memory: 4 * chunk},
		{name: "more than half of the room", size: uploadMemory, room: 8*chunk - 2, file: true},
		{name: "larger", size: uploadMemory + 1, room: 100 * chunk, file: true},
		{name: "larger, of unknown length", size: uploadMemory + 1, room: 100 * chunk, undeclared: true, file: true},
		{name: "again after an error", size: 3*chunk + 7, room: 8 * chunk, memory: 4 * chunk, refuse: 2},
		{name: "again after an error, from a file", size: uploadMemory + 7, room: 8 * chunk, file: true, refuse: 1},
	} {
		for _, dir := range []string{t.TempDir(), missing} {
			if tc.size == 0 && dir != missing {
				continue // the account has the empty one only once
			}
			t.Run(tc.name+" "+filepath.Base(dir), func(t *testing.T) {
				t.Setenv("TMPDIR", dir)
				s.readAheads.memoryUsual = tc.room
				payload := make([]byte, tc.size)
				rand.NewChaCha8([32]byte{byte(i), byte(len(dir))}).Read(payload)
				got, header, memory, puts, refuse = nil, nil, 0, 0, tc.refuse
				c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.repo.uploadBlob", "", map[string]string{"Content-Type": "application/octet-stream"})
				c.Set("repo", repo)
				c.Request().ContentLength = tc.size
				if tc.undeclared {
					c.Request().ContentLength = -1
				}
				c.Request().Body = io.NopCloser(bytes.NewReader(payload))
				if err := s.handleRepoUploadBlob(c); err != nil {
					t.Fatal(err)
				}
				if now := s.readAheads.memory.Load(); now != 0 {
					t.Errorf("%d bytes count as in memory afterwards", now)
				}
				if dir == missing && tc.file {
					if w.Code != 500 || puts != 0 {
						t.Errorf("%d and %d PUTs without a place for its file", w.Code, puts)
					}
					return
				}
				if w.Code != 200 || puts != 1+tc.refuse {
					t.Fatalf("%d after %d PUTs: %s", w.Code, puts, w.Body)
				}
				md5Sum, sha := md5.Sum(payload), sha256.Sum256(payload)
				if !bytes.Equal(got, payload) || header.Get("Content-Md5") != base64.StdEncoding.EncodeToString(md5Sum[:]) || header.Get("X-Amz-Content-Sha256") != hex.EncodeToString(sha[:]) {
					t.Errorf("S3 got %d bytes and %v", len(got), header)
				}
				if memory != tc.memory {
					t.Errorf("%d bytes in memory during the PUT, want %d", memory, tc.memory)
				}
				if left, err := os.ReadDir(dir); dir != missing && (err != nil || len(left) != 0) {
					t.Errorf("left %v, %v", left, err)
				}
			})
		}
	}
}

// Whoever knows the hashes of what is stored has it read once, to send it.
func TestPutObjectHashes(t *testing.T) {
	isolateAWSEnv(t)
	s := newTestServer(t)
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }))
	defer endpoint.Close()
	s.s3Config = &S3Config{BlobstoreEnabled: true, Bucket: "uploads", Region: "us-east-1", Endpoint: endpoint.URL, AccessKey: "test", SecretKey: "test"}
	svc, err := s.s3Client(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("payload "), 20_000)
	md5Sum, sha := md5.Sum(payload), sha256.Sum256(payload)
	for _, tc := range []struct {
		name    string
		options func(*s3.Options)
		times   int
	}{
		{"known", s3PutHashed(md5Sum[:], sha[:]), 1},
		{"unknown", s3PutObjectOptions, 2},
	} {
		body := &countedReader{Reader: bytes.NewReader(payload)}
		if _, err := svc.PutObject(t.Context(), &s3.PutObjectInput{Bucket: aws.String("uploads"), Key: aws.String("key"), Body: body}, tc.options); err != nil {
			t.Fatal(err)
		}
		if body.n != tc.times*len(payload) {
			t.Errorf("%s: %d bytes read, want %d times %d", tc.name, body.n, tc.times, len(payload))
		}
	}
}

type countedReader struct {
	*bytes.Reader
	n int
}

func (r *countedReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.n += n
	return n, err
}

// WriteTo hides the embedded reader's.
func (r *countedReader) WriteTo(w io.Writer) (int64, error) {
	return io.Copy(w, struct{ io.Reader }{r})
}

// net/http may still read the body of a PUT that has failed when the upload is over.
// By then the memory may hold another one.
func TestUploadSpoolAfterClose(t *testing.T) {
	for _, file := range []bool{false, true} {
		var room readAheads
		spool := uploadSpool{room: &room, limit: room.usual()}
		if file {
			if err := spool.toFile(); err != nil {
				t.Fatal(err)
			}
		}
		payload := bytes.Repeat([]byte{1}, 3*readAheadChunkSize)
		if _, err := spool.Write(payload); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		started := make(chan struct{}, 4)
		for range cap(started) {
			wg.Go(func() {
				p := make([]byte, 100_000)
				for first := true; ; first = false {
					n, err := spool.ReadAt(p, 200_000)
					if err != nil {
						if !errors.Is(err, os.ErrClosed) || n != 0 {
							t.Errorf("%d bytes, %v", n, err)
						}
						return
					}
					if i := bytes.IndexFunc(p, func(r rune) bool { return r != 1 }); i >= 0 {
						t.Errorf("byte %d is of another upload", i)
						return
					}
					if first {
						started <- struct{}{}
					}
				}
			})
		}
		for range cap(started) {
			<-started
		}
		spool.close()
		for range 8 { // the next uploads get the same memory
			c := readAheadChunks.Get().(*readAheadChunk)
			clear(c[:])
			defer readAheadChunks.Put(c)
		}
		wg.Wait()
		if n := room.memory.Load(); n != 0 {
			t.Errorf("%d bytes still count", n)
		}
	}
}
