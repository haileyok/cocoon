package server

import (
	"bytes"
	"context"
	"crypto/md5"
	"database/sql"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/haileyok/cocoon/metrics"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// multipartS3 takes uploads in parts, and refuses PUTs of more than limit bytes
// as S3 refuses more than 5 GB.
type multipartS3 struct {
	*httptest.Server
	t     *testing.T
	limit int64
	part  func(n int, w http.ResponseWriter, r *http.Request) bool // true if it has answered

	mu       sync.Mutex
	requests []string
	parts    map[int][]byte
	object   []byte
}

func newMultipartS3(t *testing.T, limit int64) *multipartS3 {
	m := &multipartS3{t: t, limit: limit, parts: map[int][]byte{}}
	m.Server = httptest.NewServer(http.HandlerFunc(m.serve))
	t.Cleanup(m.Close)
	return m
}

func (m *multipartS3) serve(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	n, _ := strconv.Atoi(q.Get("partNumber"))
	what := r.Method
	switch {
	case r.Method == http.MethodPost && q.Has("uploads"):
		what = "create"
	case r.Method == http.MethodPut && q.Has("partNumber"):
		what = "part"
	case r.Method == http.MethodPost && q.Has("uploadId"):
		what = "complete"
	case r.Method == http.MethodDelete && q.Has("uploadId"):
		what = "abort"
	}
	m.mu.Lock()
	m.requests = append(m.requests, what)
	m.mu.Unlock()
	if !strings.HasPrefix(r.URL.Path, "/bucket/cocoon-backup-") || !strings.HasSuffix(r.URL.Path, ".db") {
		m.t.Errorf("unexpected path %s", r.URL.Path)
	}
	if what != "create" && q.Get("uploadId") != "upload 1" {
		m.t.Errorf("%s with upload ID %q", what, q.Get("uploadId"))
	}
	if r.ContentLength > m.limit {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `<Error><Code>EntityTooLarge</Code><Message>too large</Message></Error>`)
		return
	}
	if what == "part" && m.part != nil && m.part(n, w, r) {
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		m.t.Error(err)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	switch what {
	case "create":
		fmt.Fprint(w, `<InitiateMultipartUploadResult><UploadId>upload 1</UploadId></InitiateMultipartUploadResult>`)
	case "part":
		if sum := md5.Sum(body); r.Header.Get("Content-Md5") != base64.StdEncoding.EncodeToString(sum[:]) {
			m.t.Errorf("part %d has Content-MD5 %q", n, r.Header.Get("Content-Md5"))
		}
		m.parts[n] = body
		w.Header().Set("ETag", fmt.Sprintf(`"etag %d"`, n))
	case "complete":
		var list struct {
			Part []struct {
				PartNumber int
				ETag       string
			}
		}
		if err := xml.Unmarshal(body, &list); err != nil {
			m.t.Error(err)
		}
		for i, p := range list.Part {
			if p.PartNumber != i+1 || p.ETag != fmt.Sprintf(`"etag %d"`, i+1) {
				m.t.Errorf("part %d of the list is %+v", i+1, p)
			}
			m.object = append(m.object, m.parts[p.PartNumber]...)
		}
		fmt.Fprint(w, `<CompleteMultipartUploadResult><ETag>"whole"</ETag></CompleteMultipartUploadResult>`)
	case "abort":
		w.WriteHeader(http.StatusNoContent)
	default:
		m.t.Errorf("unexpected request %s %s", r.Method, r.URL)
	}
}

// config lets a test upload in parts without a database of 5 GB.
func (m *multipartS3) config(t *testing.T) *S3Config {
	put, part := backupMaxPut, backupMinPart
	backupMaxPut, backupMinPart = m.limit, m.limit
	t.Cleanup(func() { backupMaxPut, backupMinPart = put, part })
	return &S3Config{BackupsEnabled: true, Endpoint: m.URL, Bucket: "bucket", Region: "test", AccessKey: "test", SecretKey: "test"}
}

func TestBackupLargerThanOnePut(t *testing.T) {
	isolateAWSEnv(t)
	t.Chdir(t.TempDir())
	s := newTestServer(t)
	account := s.createTestAccount(t, "large.pds.test")
	m := newMultipartS3(t, 200<<10)
	s.s3Config = m.config(t)
	refused := false
	m.part = func(n int, w http.ResponseWriter, r *http.Request) bool {
		if n != 2 || refused {
			return false
		}
		refused = true
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	s.doBackup(t.Context())

	if _, err := os.Stat("last-backup.txt"); err != nil {
		t.Error("the backup isn't recorded:", err)
	}
	if len(m.parts) < 3 || m.requests[0] != "create" || m.requests[len(m.requests)-1] != "complete" || len(m.requests) != len(m.parts)+3 {
		t.Errorf("%d parts, requests %v", len(m.parts), m.requests)
	}
	for n, p := range m.parts {
		if n < len(m.parts) && len(p) != 200<<10 {
			t.Errorf("part %d has %d bytes: some services want all but the last to be the same size", n, len(p))
		}
	}
	// One object, and a SQLite file like every other backup.
	if err := os.WriteFile("uploaded.db", m.object, 0o600); err != nil {
		t.Fatal(err)
	}
	restored, err := sql.Open("sqlite3", "file:uploaded.db?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	var result string
	if err := restored.QueryRow("PRAGMA integrity_check").Scan(&result); err != nil || result != "ok" {
		t.Errorf("integrity_check: %s, %v", result, err)
	}
	var key []byte
	if err := restored.QueryRow("SELECT signing_key FROM repos WHERE did = ?", account.Did).Scan(&key); err != nil || !bytes.Equal(key, account.SigningKey) {
		t.Errorf("the account's key is not in the backup: %v", err)
	}
}

// An upload that fails must not leave its parts in the bucket, where nobody sees
// them in a list but everybody pays for them.
func TestBackupPartsRemovedAfterFailure(t *testing.T) {
	for _, why := range []string{"refused", "shutdown"} {
		t.Run(why, func(t *testing.T) {
			isolateAWSEnv(t)
			t.Chdir(t.TempDir())
			s := newTestServer(t)
			m := newMultipartS3(t, 200<<10)
			s.s3Config = m.config(t)
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			m.part = func(n int, w http.ResponseWriter, r *http.Request) bool {
				if n < 2 {
					return false
				}
				if why == "shutdown" {
					stop()
					_, _ = io.Copy(io.Discard, r.Body)
					<-r.Context().Done()
				} else {
					w.WriteHeader(http.StatusForbidden)
				}
				return true
			}
			s.doBackup(ctx)
			m.mu.Lock()
			defer m.mu.Unlock()
			if got := strings.Join(m.requests, " "); got != "create part part abort" {
				t.Errorf("requests: %s", got)
			}
			if _, err := os.Stat("last-backup.txt"); !os.IsNotExist(err) {
				t.Errorf("a failed backup is recorded: %v", err)
			}
		})
	}
}

func TestBackupPartSize(t *testing.T) {
	for _, size := range []int64{backupMaxPut + 1, 50e9, 625e9, 640e9, 671088640000, 671088640001, 5e12} {
		part := backupPartSize(size)
		if n := (size + part - 1) / part; n > 10000 || part < 5<<20 || part > 5e9 {
			t.Errorf("%d bytes: %d parts of %d", size, n, part)
		}
	}
	if got := backupPartSize(50e9); got != 64<<20 {
		t.Errorf("parts of %d for 50 GB", got)
	}
}

func TestBackupRemovesLeftovers(t *testing.T) {
	isolateAWSEnv(t)
	t.Chdir(t.TempDir())
	s := newTestServer(t)
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	defer endpoint.Close()
	s.s3Config = &S3Config{BackupsEnabled: true, Endpoint: endpoint.URL, Bucket: "bucket", Region: "test", AccessKey: "test", SecretKey: "test"}
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)

	file := func(name string, age time.Duration) {
		t.Helper()
		path := filepath.Join(tmp, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, time.Now().Add(-age), time.Now().Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	// Left by a killed process of an earlier version, which locked nothing.
	file("cocoon-backup-123.db", 25*time.Hour)
	file("cocoon-backup-123.db-journal", 25*time.Hour)
	// Left by a killed process of this one, just now.
	file("cocoon-backup-456/snapshot.db", 0)
	file("cocoon-backup-456/snapshot.db-journal", 0)
	// Perhaps in use by a server of an earlier version.
	file("cocoon-backup-789.db", time.Hour)
	// In use by another server of this version.
	file("cocoon-backup-1011/snapshot.db", 48*time.Hour)
	other, err := os.Open(filepath.Join(tmp, "cocoon-backup-1011"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := syscall.Flock(int(other.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	// Not ours at all.
	file("cocoon-backup-2024-01-02.db", 48*time.Hour)
	file("cocoon-backup-mine/notes.txt", 48*time.Hour)
	file("cocoon-backup-12.db.gz", 48*time.Hour)
	file("elsewhere/snapshot.db", 48*time.Hour)
	if err := os.Symlink(filepath.Join(tmp, "elsewhere"), filepath.Join(tmp, "cocoon-backup-13")); err != nil {
		t.Fatal(err)
	}

	s.doBackup(t.Context())
	if _, err := os.Stat("last-backup.txt"); err != nil {
		t.Fatal("the backup failed:", err)
	}
	var left []string
	if err := filepath.WalkDir(tmp, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			name, _ := filepath.Rel(tmp, path)
			left = append(left, name)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	want := "cocoon-backup-1011/snapshot.db cocoon-backup-12.db.gz cocoon-backup-13 cocoon-backup-2024-01-02.db cocoon-backup-789.db cocoon-backup-mine/notes.txt elsewhere/snapshot.db"
	if got := strings.Join(left, " "); got != want {
		t.Errorf("left:\n%s\nwant:\n%s", got, want)
	}
}

// While it is in use, no other server takes the snapshot for a leftover.
func TestBackupSnapshotIsLocked(t *testing.T) {
	isolateAWSEnv(t)
	t.Chdir(t.TempDir())
	s := newTestServer(t)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	uploaded := false
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uploaded = true
		removeBackupLeftovers(s.logger)
		if found, _ := filepath.Glob(filepath.Join(tmp, "*", "snapshot.db")); len(found) != 1 {
			t.Errorf("snapshots during the upload: %v", found)
		}
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	defer endpoint.Close()
	s.s3Config = &S3Config{BackupsEnabled: true, Endpoint: endpoint.URL, Bucket: "bucket", Region: "test", AccessKey: "test", SecretKey: "test"}
	s.doBackup(t.Context())
	if files, err := os.ReadDir(tmp); !uploaded || err != nil || len(files) != 0 {
		t.Errorf("uploaded: %v, left: %v, %v", uploaded, files, err)
	}
}

func TestBackupFailureSaysSinceWhen(t *testing.T) {
	isolateAWSEnv(t)
	t.Chdir(t.TempDir())
	s := newTestServer(t)
	var logs bytes.Buffer
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))
	status := http.StatusForbidden
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(status)
	}))
	defer endpoint.Close()
	s.s3Config = &S3Config{BackupsEnabled: true, Endpoint: endpoint.URL, Bucket: "bucket", Region: "test", AccessKey: "test", SecretKey: "test"}
	failures := metrics.BackupFailures.WithLabelValues()
	success := metrics.BackupLastSuccess.WithLabelValues()
	before := testutil.ToFloat64(failures)

	s.doBackup(t.Context())
	if got := logs.String(); !strings.Contains(got, "level=ERROR") || !strings.Contains(got, "last_backup=never") {
		t.Errorf("log of a failure without any backup before:\n%s", got)
	}
	if got := testutil.ToFloat64(failures) - before; got != 1 {
		t.Errorf("%v failures counted", got)
	}

	logs.Reset()
	if err := os.WriteFile("last-backup.txt", []byte(time.Now().Add(-26*time.Hour).Format(time.RFC3339Nano)), 0o600); err != nil {
		t.Fatal(err)
	}
	s.doBackup(t.Context())
	if got := logs.String(); !strings.Contains(got, "level=ERROR") || !strings.Contains(got, "since_last_backup=26h0m0s") {
		t.Errorf("log of a failure after 26 hours:\n%s", got)
	}

	logs.Reset()
	status = http.StatusOK
	start := time.Now()
	s.doBackup(t.Context())
	if got := logs.String(); strings.Contains(got, "level=ERROR") {
		t.Errorf("log of a backup that worked:\n%s", got)
	}
	if got := testutil.ToFloat64(success); got < float64(start.Unix()) || got > float64(time.Now().Unix()+1) {
		t.Errorf("last success %v, started at %d", got, start.Unix())
	}
	if got := testutil.ToFloat64(failures) - before; got != 2 {
		t.Errorf("%v failures counted", got)
	}
}

// The age of the last backup is known from the start, and also if the settings
// keep backups from running. Where there are none to expect, there is no metric
// that an alert would go off for.
func TestBackupMetricFromTheStart(t *testing.T) {
	isolateAWSEnv(t)
	t.Chdir(t.TempDir())
	last := time.Now().Add(-30 * time.Minute)
	if err := os.WriteFile("last-backup.txt", []byte(last.Format(time.RFC3339Nano)), 0o600); err != nil {
		t.Fatal(err)
	}
	done, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		name   string
		dbType string
		config *S3Config
		series int
	}{
		{"disabled", "sqlite", &S3Config{}, 0},
		{"PostgreSQL", "postgres", &S3Config{BackupsEnabled: true}, 0},
		{"enabled without a bucket", "sqlite", &S3Config{BackupsEnabled: true, Region: "test"}, 1},
		{"enabled", "sqlite", &S3Config{BackupsEnabled: true, Region: "test", Bucket: "bucket", AccessKey: "test", SecretKey: "test"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t)
			s.dbType, s.s3Config = tc.dbType, tc.config
			metrics.BackupLastSuccess.Reset()
			metrics.BackupFailures.Reset()
			s.backupRoutine(done)
			if n := testutil.CollectAndCount(metrics.BackupLastSuccess); n != tc.series {
				t.Fatalf("%d series, want %d", n, tc.series)
			}
			if n := testutil.CollectAndCount(metrics.BackupFailures); n != tc.series {
				t.Fatalf("%d series of failures, want %d", n, tc.series)
			}
			if tc.series == 1 {
				if got := testutil.ToFloat64(metrics.BackupLastSuccess); got != float64(last.Unix()) {
					t.Errorf("last success %v, want %d", got, last.Unix())
				}
			}
		})
	}
}
