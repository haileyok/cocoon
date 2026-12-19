package server

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/jcalabro/atmos/cbor"
)

// stalledClient asks for target and reads only the headers of the answer. What
// it returns goes on reading.
func stalledClient(t *testing.T, srv *httptest.Server, target string, headers ...string) *http.Response {
	t.Helper()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	headers = append(headers, "Host: pds.test", "", "")
	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\n%s", target, strings.Join(headers, "\r\n")); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReaderSize(conn, 4<<10), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%s: %d", target, res.StatusCode)
	}
	return res
}

func blobTarget(acct *testAccount, c cbor.CID) string {
	return "/xrpc/com.atproto.sync.getBlob?did=" + acct.Did + "&cid=" + c.String()
}

// randomBytes is the same n bytes each time.
func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.NewChaCha8([32]byte{1}).Read(b)
	return b
}

// getBlob needs no login. So what a client that reads slowly costs in memory
// can't depend on how large the blob is.
func TestGetBlobToAClientThatDoesNotReadHoldsLittle(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		const size = 48 << 20
		target := blobTarget(acct, publishBlob(t, s, acct, strings.Repeat("0123456789abcde\n", size/16), "video/mp4"))
		srv := httptest.NewServer(s.echo)
		t.Cleanup(srv.Close)
		before := heapMB()
		res := stalledClient(t, srv, target)
		time.Sleep(300 * time.Millisecond)
		if held := heapMB() - before; held > 8 {
			t.Errorf("a client that reads nothing holds %.0f MB of a blob of %d", held, size>>20)
		}
		if n, err := io.Copy(io.Discard, res.Body); n != size || err != nil {
			t.Errorf("then it got %d bytes, %v", n, err)
		}
	})
}

// A blob comes back whole wherever its parts and the pages they are read in end.
func TestGetBlobOfEverySize(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		srv := httptest.NewServer(s.echo)
		t.Cleanup(srv.Close)
		const page = blobPageParts * blockSize
		sizes := func(when string) {
			for _, size := range []int{1, blockSize - 1, blockSize, blockSize + 1, page - 1, page, page + 1, page + blockSize, 2 * page, 2*page + 1} {
				data := string(randomBytes(size))
				res, err := http.Get(srv.URL + blobTarget(acct, publishBlob(t, s, acct, data, "video/mp4")))
				if err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(res.Body)
				_ = res.Body.Close()
				if err != nil || res.StatusCode != 200 || res.ContentLength != int64(size) || !bytes.Equal(got, []byte(data)) {
					t.Errorf("%s, %d bytes: status %d, length %d, got %d bytes, %v", when, size, res.StatusCode, res.ContentLength, len(got), err)
				}
			}
		}
		sizes("with room")
		s.readAheads.memoryUsual = 1
		sizes("without room")
		srv.Close() // waits for the handlers
		if memory, _, _ := s.readAheads.holds(); memory != 0 {
			t.Errorf("%d bytes are still held", memory)
		}
	})
}

type writeSizes struct {
	http.ResponseWriter
	sizes []int
}

func (w *writeSizes) Write(b []byte) (int, error) {
	w.sizes = append(w.sizes, len(b))
	return w.ResponseWriter.Write(b)
}

// Each write is a system call, and packets of its own. So a page goes out in one.
func TestGetBlobWritesPages(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		const page = blobPageParts * blockSize
		for size, want := range map[int][]int{500_000: {500_000}, page: {page}, 2*page + 1: {page, page, 1}} {
			target := blobTarget(acct, publishBlob(t, s, acct, string(randomBytes(size)), "video/mp4"))
			w := &writeSizes{ResponseWriter: httptest.NewRecorder()}
			s.echo.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
			w.sizes = slices.DeleteFunc(w.sizes, func(n int) bool { return n == 0 })
			if !slices.Equal(w.sizes, want) {
				t.Errorf("%d bytes were written as %v, not %v", size, w.sizes, want)
			}
		}
	})
}

// Without room a blob keeps its part, and not the buffer that the next query reads into.
func TestGetBlobKeepsItsPart(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		s.readAheads.memoryUsual = 1
		var bodies []*storedBlob
		for _, text := range []string{"one ", "two "} {
			blob, err := s.getPublicBlob(t.Context(), acct.Did, cidutil.KeyOf(publishBlob(t, s, acct, strings.Repeat(text, 1000), "text/plain")))
			if err != nil {
				t.Fatal(err)
			}
			body, err := s.openStoredBlob(t.Context(), blob.ID, blob.Size)
			if err != nil {
				t.Fatal(err)
			}
			defer body.close()
			bodies = append(bodies, body)
		}
		if got := string(bodies[0].page); got != strings.Repeat("one ", 1000) {
			t.Errorf("the first blob is %.20q, after another was read", got)
		}
	})
}

// While other downloads hold all the memory, a slow client holds one part.
func TestManySlowGetBlobsHoldLittle(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		const size = 16 << 20
		target := blobTarget(acct, publishBlob(t, s, acct, strings.Repeat("0123456789abcde\n", size/16), "video/mp4"))
		srv := httptest.NewServer(s.echo)
		t.Cleanup(srv.Close)
		s.readAheads.memoryUsual = 4 << 20
		before := heapMB()
		var clients []*http.Response
		for range 60 {
			clients = append(clients, stalledClient(t, srv, target))
		}
		time.Sleep(500 * time.Millisecond)
		if held := heapMB() - before; held > 16 { // 4 and 56 parts, and 60 connections
			t.Errorf("60 clients that read nothing hold %.0f MB", held)
		}
		for i, res := range []*http.Response{clients[0], clients[59]} {
			if n, err := io.Copy(io.Discard, res.Body); n != size || err != nil {
				t.Errorf("client %d then got %d bytes, %v", i, n, err)
			}
		}
	})
}

// A blob that is deleted while it is sent must not look complete: an account's
// deletion takes the parts first and the blob's row later.
func TestGetBlobFreedWhileItIsSent(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		srv := httptest.NewServer(s.echo)
		t.Cleanup(srv.Close)
		const size = 48 << 20
		for _, freed := range [][]string{
			{"DELETE FROM blob_parts WHERE idx > 100"},
			{"DELETE FROM blob_parts"},
			{"DELETE FROM blob_parts", "DELETE FROM blobs"},
		} {
			c := publishBlob(t, s, acct, strings.Repeat("0123456789abcde\n", size/16), "video/mp4")
			res := stalledClient(t, srv, blobTarget(acct, c))
			for _, q := range freed {
				if err := s.db.Exec(t.Context(), q, nil).Error; err != nil {
					t.Fatal(err)
				}
			}
			if n, err := io.Copy(io.Discard, res.Body); n >= size || err == nil {
				t.Errorf("after %v the client got %d bytes of %d and no error", freed, n, size)
			}
			for _, q := range []string{"DELETE FROM blob_parts", "DELETE FROM blobs"} {
				if err := s.db.Exec(t.Context(), q, nil).Error; err != nil {
					t.Fatal(err)
				}
			}
		}
	})
}

// getRepo needs no login either. What a slow client hasn't taken goes to a file
// without a name, and is gone when the client is.
func TestGetRepoToAClientThatDoesNotReadHoldsLittle(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		dir := t.TempDir()
		s.readAheads.create = tempIn(dir)
		fillRepo(t, s, acct.Did, 480)
		var want bytes.Buffer
		if err := s.writeRepoCAR(t.Context(), &want, acct.Did, ""); err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(s.echo)
		t.Cleanup(srv.Close)
		before := heapMB()
		res := stalledClient(t, srv, "/xrpc/com.atproto.sync.getRepo?did="+acct.Did)
		time.Sleep(500 * time.Millisecond)
		if held := heapMB() - before; held > 12 {
			t.Errorf("a client that reads nothing holds %.0f MB of a repo of %d", held, want.Len()>>20)
		}
		if memory, files, n := s.readAheads.holds(); memory > readAheadMemoryEach || files < 30<<20 || n != 1 {
			t.Errorf("%d responses hold %d bytes in memory and %d in files", n, memory, files)
		}
		if names, err := os.ReadDir(dir); len(names) != 0 || err != nil {
			t.Errorf("a crash would leave %v, %v", names, err)
		}
		got, err := io.ReadAll(res.Body)
		if err != nil || !bytes.Equal(got, want.Bytes()) {
			t.Errorf("then it got %d bytes of %d, %v", len(got), want.Len(), err)
		}
		srv.Close() // waits for the handler
		if memory, files, n := s.readAheads.holds(); memory != 0 || files != 0 || n != 0 {
			t.Errorf("afterwards %d responses hold %d bytes in memory and %d in files", n, memory, files)
		}
	})
}

// tempIn is createTemp for a directory that may be in memory.
func tempIn(dir string) func() (*os.File, error) {
	return func() (*os.File, error) {
		f, err := os.CreateTemp(dir, "")
		if err == nil {
			err = os.Remove(f.Name())
		}
		return f, err
	}
}

func noFile() (*os.File, error) { return nil, os.ErrPermission }

func (r *readAheads) holds() (memory, files int64, large int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.memory.Load(), r.files, len(r.large)
}

// Whatever the sizes and speeds, the client gets the same bytes in the same
// order, by way of memory or of a file, and nothing is held at the end.
func TestReadAheadKeepsTheOrder(t *testing.T) {
	file := tempIn(t.TempDir())
	readOnly := filepath.Join(t.TempDir(), "read-only")
	if err := os.WriteFile(readOnly, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]*readAheads{
		"as in the server":             {},
		"little memory":                {memoryEach: 600 << 10, create: file},
		"files only":                   {memoryEach: 1, create: file},
		"files, then memory":           {memoryEach: 1, create: file, filesMax: 1 << 20},
		"memory only":                  {memoryEach: 600 << 10, create: noFile},
		"over the limits alone":        {memoryEach: 1, create: file, filesMax: 1 << 20, memoryMax: 1 << 20},
		"over that of memory":          {memoryEach: 1, create: noFile, memoryMax: 1 << 20},
		"a file that can't be written": {memoryEach: 600 << 10, create: func() (*os.File, error) { return os.Open(readOnly) }},
	} {
		t.Run(name, func(t *testing.T) {
			for seed := range uint64(12) {
				random := rand.New(rand.NewPCG(seed, 1))
				want := randomBytes(random.IntN(6 << 20))
				pause := func(random *rand.Rand, one int) {
					if random.IntN(one) == 0 {
						time.Sleep(time.Duration(random.IntN(3000)) * time.Microsecond)
					}
				}
				writes, reads := 1+random.IntN(40), 1+random.IntN(40)
				sp := r.start(t.Context(), func(_ context.Context, w io.Writer) error {
					random := rand.New(rand.NewPCG(seed, 2))
					for rest := want; len(rest) > 0; {
						n := min(len(rest), 1+random.IntN(200<<10))
						if _, err := w.Write(rest[:n]); err != nil {
							return err
						}
						rest = rest[n:]
						pause(random, writes)
					}
					return nil
				})
				var got []byte
				for {
					piece, err := sp.next()
					if err == io.EOF {
						break
					}
					if err != nil {
						t.Fatalf("seed %d: %v", seed, err)
					}
					got = append(got, piece...)
					pause(random, reads)
				}
				sp.stop()
				if !bytes.Equal(got, want) {
					t.Fatalf("seed %d: got %d bytes, want %d", seed, len(got), len(want))
				}
				if memory, files, n := r.holds(); memory != 0 || files != 0 || n != 0 {
					t.Fatalf("seed %d: %d responses still hold %d bytes in memory and %d in files", seed, n, memory, files)
				}
			}
		})
	}
}

// repeated begins a response of n bytes.
func repeated(t *testing.T, r *readAheads, n int) *readAhead {
	sp := r.start(t.Context(), func(_ context.Context, w io.Writer) error {
		_, err := w.Write(bytes.Repeat([]byte("x"), n))
		return err
	})
	t.Cleanup(sp.stop)
	return sp
}

func drain(sp *readAhead) (n int, err error) {
	for {
		piece, err := sp.next()
		if err != nil {
			return n, err
		}
		n += len(piece)
	}
}

// When the files are full, slow clients are cut off and not the one that comes
// new, and only as many as it takes.
func TestSlowDownloadsMakeRoom(t *testing.T) {
	for _, files := range []bool{true, false} {
		t.Run(fmt.Sprintf("files=%v", files), func(t *testing.T) {
			r := &readAheads{memoryEach: 1, create: tempIn(t.TempDir()), filesMax: 10 << 20, memoryMax: 1}
			if !files {
				r.create, r.memoryMax = noFile, 10<<20
			}
			var slow []*readAhead
			for i := range 3 {
				sp := repeated(t, r, 3<<20)
				<-sp.done
				sp.mu.Lock()
				sp.began = time.Now().Add(-time.Duration(i+1) * time.Minute)
				sp.mu.Unlock()
				slow = append(slow, sp)
			}
			fast := repeated(t, r, 4<<20)
			<-fast.done
			if n, err := drain(fast); n != 4<<20 || err != io.EOF {
				t.Errorf("the new client got %d bytes, %v", n, err)
			}
			// The one that would have taken the longest.
			if n, err := drain(slow[2]); n != 0 || err != errCutOff {
				t.Errorf("the slowest client got %d bytes, %v", n, err)
			}
			for _, sp := range slow[:2] {
				if n, err := drain(sp); n != 3<<20 || err != io.EOF {
					t.Errorf("another slow client got %d bytes, %v", n, err)
				}
			}
		})
	}
}

// A client that is cut off before it got anything gets an answer that says so.
// fillReadAheads makes a download that is about to be done hold all the room.
func fillReadAheads(t *testing.T, s *Server) {
	other := &readAhead{room: &s.readAheads, taken: 1 << 40, began: time.Now()}
	s.readAheads.create = tempIn(t.TempDir())
	s.readAheads.memoryEach, s.readAheads.memoryMax, s.readAheads.filesMax = 1, 1, 1<<20
	s.readAheads.files, s.readAheads.large = 1<<20, map[*readAhead]int64{other: 1 << 20}
}

func TestGetRepoWithoutRoom(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		fillReadAheads(t, s)
		w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRepo?did="+acct.Did, "", nil)
		if w.Code != http.StatusServiceUnavailable || errorName(w) != "NotEnoughResources" || w.Header().Get("Retry-After") == "" {
			t.Errorf("%d %s %v", w.Code, w.Body, w.Header())
		}
		if memory, files, n := s.readAheads.holds(); memory != 0 || files != 1<<20 || n != 1 {
			t.Errorf("%d responses hold %d bytes in memory and %d in files", n, memory, files)
		}
	})
}

func TestFileSpace(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("not known here")
	}
	f, err := tempIn(t.TempDir())()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if free, _, ok := fileSpace(f); !ok || free <= 0 {
		t.Errorf("free %d, %v", free, ok)
	}
	// Every Linux has /dev/shm in memory. There a file would save nothing.
	t.Setenv("TMPDIR", "/dev/shm")
	if f, err := createTemp(); err == nil {
		t.Errorf("created %s", f.Name())
	}
}

// With many clients, too little room for them and no order in which they come,
// each gets all of its download or an error, and in the end nothing is held.
func TestManyDownloadsWithLittleRoom(t *testing.T) {
	want := randomBytes(3 << 20)
	for _, files := range []bool{true, false} {
		r := &readAheads{memoryEach: 600 << 10, memoryUsual: 4 << 20, memoryMax: 4 << 20, create: tempIn(t.TempDir()), filesMax: 12 << 20}
		if !files {
			r.create, r.memoryMax = noFile, 12<<20
		}
		var whole, cut atomic.Int64
		var clients sync.WaitGroup
		for i := range 60 {
			clients.Go(func() {
				random := rand.New(rand.NewPCG(uint64(i), 3))
				time.Sleep(time.Duration(random.IntN(100)) * time.Millisecond)
				body := want[:random.IntN(len(want))]
				sp := r.start(t.Context(), func(_ context.Context, w io.Writer) error {
					_, err := w.Write(body)
					return err
				})
				defer sp.stop()
				if random.IntN(8) == 0 {
					return // the client went away
				}
				var got []byte
				for slow := random.IntN(3) == 0; ; {
					piece, err := sp.next()
					if err == io.EOF && bytes.Equal(got, body) {
						whole.Add(1)
						return
					}
					if err == errCutOff {
						cut.Add(1)
						return
					}
					if err != nil {
						t.Errorf("client %d: %d bytes of %d, %v", i, len(got), len(body), err)
						return
					}
					got = append(got, piece...)
					if slow {
						time.Sleep(20 * time.Millisecond)
					}
				}
			})
		}
		clients.Wait()
		t.Logf("files=%v: %d got everything, %d were cut off", files, whole.Load(), cut.Load())
		if whole.Load() == 0 {
			t.Errorf("files=%v: nobody got everything", files)
		}
		if memory, files, n := r.holds(); memory != 0 || files != 0 || n != 0 {
			t.Errorf("files=%v: %d downloads still hold %d bytes in memory and %d in files", files, n, memory, files)
		}
	}
}
