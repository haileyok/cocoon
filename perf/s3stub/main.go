// Command s3stub is as much of S3 as the two PDSes use, for local perf runs:
// objects and multipart uploads, path-style, in memory. It checks no
// signature. -delay stands for the distance to a real bucket.
package main

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/xml"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:2591", "where to listen, over http")
	delay := flag.Duration("delay", 0, "wait this long before every answer")
	room := flag.Int64("max-mb", 8192, "forget the oldest objects beyond this much")
	flag.Parse()
	s := &store{objects: map[string][]byte{}, uploads: map[string]map[int][]byte{}, room: *room << 20}
	log.Printf("s3stub: on %s", *addr)
	log.Fatal(http.ListenAndServe(*addr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_health" {
			return
		}
		// The body first, as a real server can't know the outcome before.
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		time.Sleep(*delay)
		s.serve(w, r, body)
	})))
}

type store struct {
	mu      sync.RWMutex
	objects map[string][]byte // by /bucket/key
	order   []string
	uploads map[string]map[int][]byte
	size    int64
	room    int64
}

func (s *store) put(key string, body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.objects[key]; ok {
		s.size -= int64(len(old))
	} else {
		s.order = append(s.order, key)
	}
	s.objects[key] = body
	s.size += int64(len(body))
	for s.size > s.room && len(s.order) > 1 {
		s.size -= int64(len(s.objects[s.order[0]]))
		delete(s.objects, s.order[0])
		s.order = s.order[1:]
	}
}

func (s *store) get(key string) ([]byte, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.objects[key]
	return b, ok
}

func (s *store) remove(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b, ok := s.objects[key]; ok {
		s.size -= int64(len(b))
		delete(s.objects, key)
		s.order = slices.DeleteFunc(s.order, func(k string) bool { return k == key })
	}
}

func etag(b []byte) string {
	// Not the MD5 of all of it, which would cost more than the PDS's own work.
	sum := md5.Sum(b[:min(len(b), 1024)])
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func answerXML(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, xml.Header)
	_ = xml.NewEncoder(w).Encode(v)
}

func noSuchKey(w http.ResponseWriter) {
	answerXML(w, http.StatusNotFound, struct {
		XMLName xml.Name `xml:"Error"`
		Code    string
	}{Code: "NoSuchKey"})
}

func (s *store) serve(w http.ResponseWriter, r *http.Request, body []byte) {
	key, q := r.URL.Path, r.URL.Query()
	upload := q.Get("uploadId")
	switch {
	case r.Method == http.MethodPut && upload != "":
		n, _ := strconv.Atoi(q.Get("partNumber"))
		s.mu.Lock()
		if s.uploads[upload] != nil {
			s.uploads[upload][n] = body
		}
		s.mu.Unlock()
		w.Header().Set("Etag", etag(body))
	case r.Method == http.MethodPut && r.Header.Get("X-Amz-Copy-Source") != "":
		from, _ := url.PathUnescape(r.Header.Get("X-Amz-Copy-Source"))
		b, ok := s.get("/" + strings.TrimPrefix(from, "/"))
		if !ok {
			noSuchKey(w)
			return
		}
		s.put(key, b)
		answerXML(w, http.StatusOK, struct {
			XMLName      xml.Name `xml:"CopyObjectResult"`
			ETag         string
			LastModified string
		}{ETag: etag(b), LastModified: time.Now().UTC().Format(time.RFC3339)})
	case r.Method == http.MethodPut:
		s.put(key, body)
		w.Header().Set("Etag", etag(body))
	case r.Method == http.MethodPost && q.Has("uploads"):
		id := fmt.Sprintf("u%d", time.Now().UnixNano())
		s.mu.Lock()
		s.uploads[id] = map[int][]byte{}
		s.mu.Unlock()
		answerXML(w, http.StatusOK, struct {
			XMLName               xml.Name `xml:"InitiateMultipartUploadResult"`
			Bucket, Key, UploadId string
		}{Bucket: "b", Key: key, UploadId: id})
	case r.Method == http.MethodPost && upload != "":
		s.mu.Lock()
		parts := s.uploads[upload]
		delete(s.uploads, upload)
		s.mu.Unlock()
		var all []byte
		for n := 1; n <= len(parts); n++ {
			all = append(all, parts[n]...)
		}
		s.put(key, all)
		answerXML(w, http.StatusOK, struct {
			XMLName           xml.Name `xml:"CompleteMultipartUploadResult"`
			Bucket, Key, ETag string
		}{Bucket: "b", Key: key, ETag: etag(all)})
	case r.Method == http.MethodPost && q.Has("delete"):
		var in struct {
			Object []struct{ Key string }
		}
		_ = xml.Unmarshal(body, &in)
		for _, o := range in.Object {
			s.remove(strings.TrimSuffix(key, "/") + "/" + o.Key)
		}
		answerXML(w, http.StatusOK, struct {
			XMLName xml.Name `xml:"DeleteResult"`
		}{})
	case r.Method == http.MethodDelete:
		s.remove(key)
		w.WriteHeader(http.StatusNoContent)
	case q.Get("list-type") == "2":
		answerXML(w, http.StatusOK, struct {
			XMLName  xml.Name `xml:"ListBucketResult"`
			KeyCount int
		}{})
	default:
		b, ok := s.get(key)
		if !ok {
			noSuchKey(w)
			return
		}
		h := w.Header()
		h.Set("Content-Length", strconv.Itoa(len(b)))
		h.Set("Etag", etag(b))
		h.Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
		if r.Method != http.MethodHead {
			_, _ = w.Write(b)
		}
	}
}
