package server

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Anybody can have an account and a space. So what a client that reads slowly
// costs in memory can't depend on how much it asks for, as for public downloads.
func TestSpaceDownloadsToAClientThatDoesNotReadHoldLittle(t *testing.T) {
	const size = 40 << 20
	p := newSpaceNet(t).newPDS()
	dir := t.TempDir()
	p.s.readAheads.create = tempIn(dir)
	alice := p.createActor("alice")
	sp := createSpace(t, alice, spaceOpts{})
	blob, c := spaceBlobsUpload(t, alice, randomBytes(size))
	mustOK(t, doWrite(alice, sp, writeOpts{rkey: "photo", record: spaceBlobsRecord("photo", blob)}))
	for i := range size / 900_000 {
		mustOK(t, alice.post("com.atproto.space.createRecord", map[string]any{"space": sp, "repo": alice.did, "collection": "com.example.note",
			"rkey": fmt.Sprint("r", i), "record": map[string]any{"text": strings.Repeat("x", 900_000)}}))
	}
	of := "?space=" + sp + "&repo=" + alice.did
	for target, filed := range map[string]int64{
		"/xrpc/com.atproto.space.getBlob" + of + "&cid=" + c: 0,
		"/xrpc/com.atproto.space.getRepo" + of:               size - 8<<20,
	} {
		name, _, _ := strings.Cut(target, "?")
		srv := httptest.NewServer(p.s.echo)
		before := heapMB()
		res := stalledClient(t, srv, target, "Authorization: "+alice.auth()["Authorization"])
		time.Sleep(300 * time.Millisecond)
		if held := heapMB() - before; held > 10 {
			t.Errorf("%s: a client that reads nothing holds %.0f MB", name, held)
		}
		if memory, files, _ := p.s.readAheads.holds(); memory+files == 0 || memory > readAheadMemoryEach || files < filed {
			t.Errorf("%s: %d bytes are counted in memory and %d in files", name, memory, files)
		}
		n, err := io.Copy(io.Discard, res.Body)
		if err != nil || n < size-size/10 || n != res.ContentLength {
			t.Errorf("%s: then it got %d bytes of %d, %v", name, n, res.ContentLength, err)
		}
		srv.Close() // waits for the handler
		if memory, files, n := p.s.readAheads.holds(); memory != 0 || files != 0 || n != 0 {
			t.Errorf("%s: afterwards %d responses hold %d bytes in memory and %d in files", name, n, memory, files)
		}
	}
}

// An export for which there is no room is refused before any of it is sent.
func TestSpaceGetRepoWithoutRoom(t *testing.T) {
	p := newSpaceNet(t).newPDS()
	alice := p.createActor("alice")
	sp := createSpace(t, alice, spaceOpts{})
	mustOK(t, doWrite(alice, sp, writeOpts{}))
	fillReadAheads(t, p.s)
	r := alice.get("com.atproto.space.getRepo", map[string]string{"space": sp, "repo": alice.did})
	expectErr(t, r, http.StatusServiceUnavailable, "NotEnoughResources")
	if r.header.Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
}

// The headers are the reference's, which are those of the public getBlob.
func TestSpaceGetBlobHeaders(t *testing.T) {
	p := newSpaceNet(t).newPDS()
	alice := p.createActor("alice")
	sp := createSpace(t, alice, spaceOpts{})
	data := bytes.Repeat([]byte("text "), 10_000)
	headers := alice.auth()
	headers["Content-Type"] = "text/plain"
	res := mustOK(t, p.net.do(http.MethodPost, p.url, "com.atproto.repo.uploadBlob", nil, data, headers))
	blob := res.body["blob"].(map[string]any)
	c := blob["ref"].(map[string]any)["$link"].(string)
	mustOK(t, doWrite(alice, sp, writeOpts{rkey: "note", record: spaceBlobsRecord("note", blob)}))
	r := mustOK(t, alice.get("com.atproto.space.getBlob", map[string]string{"space": sp, "repo": alice.did, "cid": c}))
	if !bytes.Equal(r.raw, data) {
		t.Errorf("got %d bytes, want %d", len(r.raw), len(data))
	}
	for k, want := range map[string]string{
		"Content-Type": "text/plain; charset=utf-8", "Content-Length": fmt.Sprint(len(data)), "X-Content-Type-Options": "nosniff",
		"Content-Disposition": fmt.Sprintf("attachment; filename=%q", c), "Content-Security-Policy": "default-src 'none'; sandbox",
	} {
		if got := r.header.Get(k); got != want {
			t.Errorf("%s: %q, want %q", k, got, want)
		}
	}
}
