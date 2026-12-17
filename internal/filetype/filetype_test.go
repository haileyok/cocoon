package filetype

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// TestDetectAsFileType compares with file-type 22.0.1. Each line of
// testdata/samples.txt is a type it gave and a made-up file it gave it for,
// about as short as that can be. A "-" is no type.
func TestDetectAsFileType(t *testing.T) {
	samples, err := os.ReadFile("testdata/samples.txt")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for line := range strings.Lines(string(samples)) {
		want, encoded, _ := strings.Cut(strings.TrimSpace(line), " ")
		file, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		want = strings.TrimPrefix(strings.ReplaceAll(want, ";", "; "), "-")
		got, err := Detect(bytes.NewReader(file))
		if err != nil || got != want {
			t.Errorf("%.60q: %q, %v; want %q", file, got, err, want)
		}
		n++
	}
	if n < 170 {
		t.Fatalf("only %d samples", n)
	}
}

type failingReader struct{}

var errDisk = errors.New("disk error")

func (failingReader) ReadAt([]byte, int64) (int, error) { return 0, errDisk }

func TestDetectReportsReadErrors(t *testing.T) {
	if got, err := Detect(failingReader{}); got != "" || !errors.Is(err, errDisk) {
		t.Fatalf("%q, %v", got, err)
	}
}

// TestDetectIsBounded feeds it files that ask for a lot of work.
func TestDetectIsBounded(t *testing.T) {
	entry := func(flags, name, rest string) string {
		return "PK\x03\x04\x14\x00" + flags + strings.Repeat("\x00", 18) + string([]byte{byte(len(name)), 0}) + "\x00\x00" + name + rest
	}
	for name, file := range map[string]string{
		"entries without a size": strings.Repeat(entry("\x08\x00", "a", strings.Repeat("PK\x07\x08", 4000)), 600),
		"many entries":           strings.Repeat(entry("\x00\x00", "a", ""), 100_000),
		"byte order marks":       strings.Repeat("\xef\xbb\xbf", 1<<20),
		"ID3 tags":               strings.Repeat("ID3\x04\x00\x00\x00\x00\x00\x00", 1<<20),
		"PNG chunks":             "\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR" + strings.Repeat("\x00", 17) + strings.Repeat("\x00\x00\x00\x00tEXt\x00\x00\x00\x00", 1<<20),
	} {
		start := time.Now()
		if _, err := Detect(strings.NewReader(file)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if took := time.Since(start); took > time.Second {
			t.Errorf("%s: took %v", name, took)
		}
	}
}

func FuzzDetect(f *testing.F) {
	f.Add([]byte("PK\x03\x04"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if _, err := Detect(bytes.NewReader(b)); err != nil {
			t.Fatal(err)
		}
	})
}
