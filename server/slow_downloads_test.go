package server

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jcalabro/atmos/cbor"
)

// stalledClient asks for target and reads only the headers of the answer. What
// it returns goes on reading.
func stalledClient(t *testing.T, srv *httptest.Server, target string) *http.Response {
	t.Helper()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: pds.test\r\n\r\n", target); err != nil {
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

// patterned is n bytes without a period that a part or a page has.
func patterned(n int) string {
	b := make([]byte, 0, n+8)
	for i := 0; len(b) < n; i++ {
		b = fmt.Appendf(b, "%x,", i)
	}
	return string(b[:n])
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
		for _, size := range []int{1, blockSize - 1, blockSize, blockSize + 1, page - 1, page, page + 1, page + blockSize, 2 * page, 2*page + 1} {
			data := patterned(size)
			res, err := http.Get(srv.URL + blobTarget(acct, publishBlob(t, s, acct, data, "video/mp4")))
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if err != nil || res.StatusCode != 200 || res.ContentLength != int64(size) || !bytes.Equal(got, []byte(data)) {
				t.Errorf("%d bytes: status %d, length %d, got %d bytes, %v", size, res.StatusCode, res.ContentLength, len(got), err)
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
