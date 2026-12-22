package server

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/models"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestReserveSigningKeyRejectsIncompleteOversizedBody(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"chunked", "Transfer-Encoding: chunked\r\n\r\n25801\r\n" + strings.Repeat(" ", 150*1024+1) + "\r\n"},
		{"known length", "Content-Length: 153601\r\n\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newRoutedTestServer(t)
			done := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(done)
				s.echo.ServeHTTP(w, r)
			}))
			defer server.Close()
			conn, err := net.Dial("tcp", server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			// Keep the connection open without sending the remaining body.
			if _, err := fmt.Fprint(conn, "POST /xrpc/com.atproto.server.reserveSigningKey HTTP/1.1\r\nHost: test\r\nContent-Type: application/json\r\n"+tc.body); err != nil {
				t.Fatal(err)
			}
			response, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("oversized reservation did not receive a prompt rejection: %v", err)
			}
			defer response.Body.Close()
			if response.StatusCode != 413 || !response.Close {
				t.Fatalf("expected 413 and connection close: status=%d, close=%v", response.StatusCode, response.Close)
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("reservation handler stalled after rejection")
			}
		})
	}
}

// TestReserveKeyAnswers has the answers of the running reference.
func TestReserveKeyAnswers(t *testing.T) {
	s := newRoutedTestServer(t)
	for _, tc := range []struct{ body, message string }{
		{``, "A request body is expected but none was provided"},
		{`[]`, "Expected object value type (got []) at $"},
		{`{"did":null}`, "Expected string value type (got null) at $.did"},
		{`{"did":7}`, "Expected string value type (got 7) at $.did"},
		{`{"did":""}`, `Invalid DID (got "") at $.did`},
		{`{"did":"nope"}`, `Invalid DID (got "nope") at $.did`},
		{`{}`, ""},
		{`{"did":"did:key:abc"}`, ""},
	} {
		for _, method := range []string{"reserveSigningKey", "reserveKemKey"} {
			w := serve(s, "POST", "/xrpc/com.atproto.server."+method, tc.body, nil)
			var got struct{ Error, Message, SigningKey, KemKey string }
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if tc.message == "" && (w.Code != 200 || got.SigningKey+got.KemKey == "") || tc.message != "" && (w.Code != 400 || got.Error != "InvalidRequest" || got.Message != tc.message) {
				t.Errorf("%s with %q: %d %s, want %q", method, tc.body, w.Code, w.Body, tc.message)
			}
		}
	}
}

func TestReserveSigningKeyInputAndReuse(t *testing.T) {
	for _, body := range []string{`null`, `[]`, `{"did":""}`, `{"did":null}`, `{"did":"not-a-did"}`, `{"did":3}`, `{} {}`, `{} garbage`, `{"did":"did:web:` + strings.Repeat("a", 2041) + `"}`} {
		t.Run(body, func(t *testing.T) {
			s := newTestServer(t)
			c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.reserveSigningKey", body, nil)
			if err := s.handleServerReserveSigningKey(c); err != nil || w.Code != 400 {
				t.Fatalf("invalid input: %d %v %s", w.Code, err, w.Body.String())
			}
			var count int64
			if err := s.db.Client().Model(&models.ReservedKey{}).Count(&count).Error; err != nil {
				t.Fatal(err)
			}
			if count != 0 {
				t.Fatal("invalid input created a reservation")
			}
		})
	}
	for _, body := range []string{`{}`, `{}` + strings.Repeat(" ", 150*1024-2), `{"did":"did:web:` + strings.Repeat("a", 2040) + `"}`} {
		t.Run(fmt.Sprintf("valid bytes=%d", len(body)), func(t *testing.T) {
			s := newTestServer(t)
			c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.reserveSigningKey", body, nil)
			if err := s.handleServerReserveSigningKey(c); err != nil || w.Code != 200 {
				t.Fatalf("valid input: %d %v %s", w.Code, err, w.Body.String())
			}
		})
	}
	t.Run("chunked oversized suffix", func(t *testing.T) {
		s := newTestServer(t)
		c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.reserveSigningKey", `{}`+strings.Repeat(" ", 150*1024-1), nil)
		c.Request().ContentLength = -1
		if err := s.handleServerReserveSigningKey(c); err != nil || w.Code != 413 {
			t.Fatalf("oversize: %d %v", w.Code, err)
		}
	})
	t.Run("no dedicated generation limit and stable reuse", func(t *testing.T) {
		s := newTestServer(t)
		var first string
		for i := 0; i < 12; i++ {
			body := fmt.Sprintf(`{"did":"did:web:reservation%d.test"}`, i)
			c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.reserveSigningKey", body, nil)
			if err := s.handleServerReserveSigningKey(c); err != nil {
				t.Fatal(err)
			}
			if w.Code != 200 {
				t.Fatalf("request %d: %d, want 200", i, w.Code)
			}
			var response ServerReserveSigningKeyResponse
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.SigningKey == "" {
				t.Fatalf("missing signing key: %v", err)
			}
			if i == 0 {
				first = response.SigningKey
			}
		}
		c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.reserveSigningKey", `{"did":"did:web:reservation0.test"}`, nil)
		if err := s.handleServerReserveSigningKey(c); err != nil || w.Code != 200 {
			t.Fatalf("reuse: %d %v", w.Code, err)
		}
		var response ServerReserveSigningKeyResponse
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.SigningKey != first {
			t.Fatalf("reuse changed signing key: %v", err)
		}
	})
}

func TestReserveSigningKeyConcurrentAdmission(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			if backend == "postgres" && os.Getenv("COCOON_TEST_POSTGRES_URL") == "" {
				t.Skip("set COCOON_TEST_POSTGRES_URL to a disposable PostgreSQL database")
			}
			for _, sameDID := range []bool{false, true} {
				t.Run(fmt.Sprintf("sameDid=%v", sameDID), func(t *testing.T) {
					s := newTestServer(t)
					// A separate pool and Server ensure the database lock, not the
					// in-process repository mutex, serializes admission.
					var dialector gorm.Dialector
					if backend == "postgres" {
						address, err := url.Parse(os.Getenv("COCOON_TEST_POSTGRES_URL"))
						if err != nil {
							t.Fatal(err)
						}
						admin, err := gorm.Open(postgres.Open(address.String()), &gorm.Config{Logger: s.db.Client().Logger})
						if err != nil {
							t.Fatal(err)
						}
						schema := fmt.Sprintf("reservation_test_%d", time.Now().UnixNano())
						if err := admin.Exec("CREATE SCHEMA " + schema).Error; err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() {
							if err := admin.Exec("DROP SCHEMA " + schema + " CASCADE").Error; err != nil {
								t.Error(err)
							}
							pool, _ := admin.DB()
							_ = pool.Close()
						})
						query := address.Query()
						query.Set("search_path", schema)
						address.RawQuery = query.Encode()
						dialector = postgres.Open(address.String())
						first, err := gorm.Open(dialector, &gorm.Config{Logger: s.db.Client().Logger})
						if err != nil {
							t.Fatal(err)
						}
						s.db = db.NewDB(first)
						if err := s.db.AutoMigrate(&models.ReservedKey{}); err != nil {
							t.Fatal(err)
						}
						pool, _ := first.DB()
						t.Cleanup(func() { _ = pool.Close() })
					} else {
						var files []struct{ Name, File string }
						if err := s.db.Client().Raw("PRAGMA database_list").Scan(&files).Error; err != nil {
							t.Fatal(err)
						}
						dialector = sqlite.Open(files[0].File)
					}
					otherDB, err := gorm.Open(dialector, &gorm.Config{Logger: s.db.Client().Logger})
					if err != nil {
						t.Fatal(err)
					}
					pool, _ := otherDB.DB()
					t.Cleanup(func() { _ = pool.Close() })
					other := &Server{db: db.NewDB(otherDB), logger: s.logger}
					if !sameDID {
						rows := make([]models.ReservedKey, 9999)
						for i := range rows {
							existing := fmt.Sprintf("did:web:existing%05d.test", i)
							rows[i] = models.ReservedKey{KeyDid: fmt.Sprintf("existing-%05d", i), Did: &existing, CreatedAt: time.Now().Add(-time.Hour)}
						}
						if err := s.db.Client().CreateInBatches(rows, 200).Error; err != nil {
							t.Fatal(err)
						}
					}
					start := make(chan struct{})
					type result struct {
						status int
						key    string
						err    error
					}
					results := make(chan result, 4)
					var wg sync.WaitGroup
					for i := 0; i < 4; i++ {
						wg.Add(1)
						go func(i int) {
							defer wg.Done()
							target := s
							if i%2 != 0 {
								target = other
							}
							index := i
							if sameDID {
								index = 0
							}
							c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.reserveSigningKey", fmt.Sprintf(`{"did":"did:web:new%d.test"}`, index), nil)
							<-start
							err := target.handleServerReserveSigningKey(c)
							var body ServerReserveSigningKeyResponse
							_ = json.Unmarshal(w.Body.Bytes(), &body)
							results <- result{w.Code, body.SigningKey, err}
						}(i)
					}
					close(start)
					wg.Wait()
					close(results)
					success := 0
					keys := map[string]bool{}
					for result := range results {
						if result.err != nil {
							t.Fatal(result.err)
						}
						if result.status == 200 {
							success++
							keys[result.key] = true
						} else if result.status != 503 {
							t.Fatalf("unexpected status: %d", result.status)
						}
					}
					var count int64
					if err := s.db.Client().Model(&models.ReservedKey{}).Count(&count).Error; err != nil {
						t.Fatal(err)
					}
					if sameDID {
						if success != 4 || count != 1 || len(keys) != 1 {
							t.Fatalf("reuse: successes=%d rows=%d keys=%d", success, count, len(keys))
						}
					} else if success != 1 || count != 10000 {
						t.Fatalf("capacity: successes=%d rows=%d", success, count)
					}
					if !sameDID {
						anonymous, denied := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.reserveSigningKey", `{}`, nil)
						if err := s.handleServerReserveSigningKey(anonymous); err != nil || denied.Code != 503 {
							t.Fatalf("anonymous capacity bypass: %d %v", denied.Code, err)
						}
						var stored models.ReservedKey
						if err := s.db.Client().Where("did IS NOT NULL").Take(&stored).Error; err != nil {
							t.Fatal(err)
						}
						// Saturation does not evict an old key or prevent its reuse.
						body, _ := json.Marshal(ServerReserveSigningKeyRequest{Did: stored.Did})
						c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.reserveSigningKey", string(body), nil)
						if err := s.handleServerReserveSigningKey(c); err != nil || w.Code != 200 {
							t.Fatalf("reuse at capacity: %d %v", w.Code, err)
						}
						var response ServerReserveSigningKeyResponse
						if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.SigningKey != stored.KeyDid {
							t.Fatal("existing key changed")
						}
					}
				})
			}
		})
	}
}

func TestReserveSigningKeyDatabaseFailure(t *testing.T) {
	s := newTestServer(t)
	if err := s.db.Client().Exec("CREATE TRIGGER fail_reserved_key BEFORE INSERT ON reserved_keys BEGIN SELECT RAISE(ABORT, 'test insert failure'); END").Error; err != nil {
		t.Fatal(err)
	}
	c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.reserveSigningKey", `{}`, nil)
	if err := s.handleServerReserveSigningKey(c); err != nil || w.Code != 500 {
		t.Fatalf("insert failure: %d %v", w.Code, err)
	}
	var count int64
	if err := s.db.Client().Model(&models.ReservedKey{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("failed insert left state: %d %v", count, err)
	}
}

func countReservations(t *testing.T, s *Server, where string, args ...any) int64 {
	t.Helper()
	var count int64
	if err := s.db.Client().Model(&models.ReservedKey{}).Where(where, args...).Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	return count
}

// Unconsumed reservations expire, with a DID or without: createAccount only
// consumes them by DID, so one made without a DID is never used and goes
// after a day, and one for a DID that never moves here must not hold
// capacity for good either, so it goes after a week.
func TestReserveSigningKeyExpiresReservations(t *testing.T) {
	s := newTestServer(t)
	did := "did:web:kept.test"
	oldDid := "did:web:abandoned.test"
	empty := ""
	if err := s.db.Client().Create(&[]models.ReservedKey{
		{KeyDid: "anonymous-old", CreatedAt: time.Now().Add(-25 * time.Hour)},
		{KeyDid: "anonymous-empty-old", Did: &empty, CreatedAt: time.Now().Add(-25 * time.Hour)},
		{KeyDid: "anonymous-new", CreatedAt: time.Now().Add(-time.Hour)},
		{KeyDid: "did-old", Did: &oldDid, CreatedAt: time.Now().Add(-8 * 24 * time.Hour)},
		{KeyDid: "did-new", Did: &did, CreatedAt: time.Now().Add(-25 * time.Hour)},
	}).Error; err != nil {
		t.Fatal(err)
	}
	c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.reserveSigningKey", `{}`, nil)
	if err := s.handleServerReserveSigningKey(c); err != nil || w.Code != 200 {
		t.Fatalf("reserve: %d %v", w.Code, err)
	}
	if n := countReservations(t, s, "key_did IN ?", []string{"anonymous-old", "anonymous-empty-old", "did-old"}); n != 0 {
		t.Fatalf("expired reservations kept: %d", n)
	}
	if n := countReservations(t, s, "key_did IN ?", []string{"anonymous-new", "did-new"}); n != 2 {
		t.Fatalf("unexpired reservations removed: %d remain", n)
	}
	// Asking again for an expired DID's reservation gets a new key.
	c, w = newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.reserveSigningKey", `{"did":"`+oldDid+`"}`, nil)
	if err := s.handleServerReserveSigningKey(c); err != nil || w.Code != 200 || strings.Contains(w.Body.String(), "did-old") {
		t.Fatalf("reserve for expired DID: %d %v %s", w.Code, err, w.Body.String())
	}
}

// At capacity, the oldest anonymous reservation makes room; unexpired
// reservations for a DID are never evicted.
func TestReserveSigningKeyEvictsAnonymousAtCapacity(t *testing.T) {
	s := newTestServer(t)
	rows := make([]models.ReservedKey, maxReservedSigningKeys)
	for i := range rows {
		rows[i] = models.ReservedKey{KeyDid: fmt.Sprintf("existing-%05d", i), CreatedAt: time.Now().Add(-time.Hour)}
		if i >= 2 {
			did := fmt.Sprintf("did:web:existing%05d.test", i)
			rows[i].Did = &did
		}
	}
	rows[1].CreatedAt = time.Now().Add(-2 * time.Hour) // the oldest anonymous one
	if err := s.db.Client().CreateInBatches(rows, 200).Error; err != nil {
		t.Fatal(err)
	}
	for i, want := range []struct {
		body    string
		code    int
		evicted string
	}{
		{`{"did":"did:web:new0.test"}`, 200, "existing-00001"},
		{`{}`, 200, "existing-00000"},
		{`{"did":"did:web:new1.test"}`, 200, ""},
		{`{"did":"did:web:new2.test"}`, 503, ""},
	} {
		c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.reserveSigningKey", want.body, nil)
		if err := s.handleServerReserveSigningKey(c); err != nil || w.Code != want.code {
			t.Fatalf("request %d: %d %v, want %d", i, w.Code, err, want.code)
		}
		if want.evicted != "" && countReservations(t, s, "key_did = ?", want.evicted) != 0 {
			t.Fatalf("request %d did not evict %s", i, want.evicted)
		}
		if n := countReservations(t, s, "1 = 1"); n != maxReservedSigningKeys {
			t.Fatalf("request %d: %d reservations, want %d", i, n, maxReservedSigningKeys)
		}
	}
	if n := countReservations(t, s, "did IS NOT NULL AND did <> ''"); n != maxReservedSigningKeys {
		t.Fatalf("a DID reservation was evicted: %d remain", n)
	}
}
