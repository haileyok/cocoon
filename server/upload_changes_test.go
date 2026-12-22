package server

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/cidutil"
	"gorm.io/gorm"
)

// An upload notices what happened to the account or the blob while it was
// arriving. What comes later waits until the blob is stored, so a deletion
// removes it as well.
func TestUploadWhileTheAccountChanges(t *testing.T) {
	const file = "a picture"
	key, err := rawCID([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	changes := []struct {
		name   string
		change func(s *Server, did string) error
		code   int
		answer string
	}{
		{"account taken down", func(s *Server, did string) error {
			return s.setRepoTakedown(context.Background(), did, true, nil)
		}, 401, `{"error":"AccountTakedown","message":"Account has been taken down"}`},
		{"account deleted", func(s *Server, did string) error {
			return s.deleteAccount(context.Background(), did, nil)
		}, 400, `{"error":"InvalidRequest","message":"Account not found"}`},
		{"account deactivated", func(s *Server, did string) error { // which may upload, or it couldn't move here
			return s.setRepoDeactivated(context.Background(), did, true)
		}, 200, ""},
		{"blob taken down", func(s *Server, did string) error {
			return s.setBlobTakedown(context.Background(), did, cidutil.KeyOf(key), adminStatus{Applied: true})
		}, 400, `{"error":"InvalidRequest","message":"Blob has been takendown, cannot re-upload"}`},
	}
	eachDatabase(t, func(t *testing.T, _ string, newServer func(*testing.T) *Server) {
		for _, tc := range changes {
			for _, late := range []bool{false, true} {
				s := newServer(t)
				s.repoman = NewRepoMan(s)
				did := s.createTestAccount(t, "upload-change.pds.test").Did
				repo := mustRepoActor(t, s, did)
				upload := func(body io.Reader) (int, string) {
					t.Helper()
					c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.repo.uploadBlob", "", map[string]string{"Content-Type": "text/plain"})
					c.Set("repo", repo)
					c.Request().Body, c.Request().ContentLength = io.NopCloser(body), int64(len(file))
					if err := s.handleRepoUploadBlob(c); err != nil {
						t.Fatal(err)
					}
					return w.Code, strings.TrimSpace(w.Body.String())
				}
				blobs := func() (n int64) {
					t.Helper()
					if err := s.db.Raw(t.Context(), "SELECT COUNT(*) FROM blobs b JOIN blob_parts p ON p.blob_id = b.id", nil).Scan(&n).Error; err != nil {
						t.Fatal(err)
					}
					return n
				}
				ofBlob := tc.name == "blob taken down"
				if !late {
					if ofBlob {
						if code, answer := upload(strings.NewReader(file)); code != 200 {
							t.Fatalf("%d %s", code, answer)
						}
					}
					code, answer := upload(io.MultiReader(strings.NewReader(file), readerFunc(func([]byte) (int, error) {
						if err := tc.change(s, did); err != nil {
							t.Error(err)
						}
						return 0, io.EOF
					})))
					if code != tc.code || tc.answer != "" && answer != tc.answer {
						t.Errorf("%s while it arrived: %d %s", tc.name, code, answer)
					}
					if n := blobs(); !ofBlob && (n == 1) != (code == 200) {
						t.Errorf("%s while it arrived: %d blobs are stored", tc.name, n)
					}
					continue
				}

				done := make(chan error, 1)
				// On PostgreSQL the next server has the same callbacks.
				started := false
				if err := watched(s.db.Client()).Callback().Raw().Before("gorm:raw").Register("change", func(tx *gorm.DB) {
					if started || !strings.HasPrefix(tx.Statement.SQL.String(), "INSERT INTO blob_parts") {
						return
					}
					started = true
					go func() { done <- tc.change(s, did) }()
					select {
					case err := <-done:
						t.Errorf("%s: it didn't wait for the upload, %v", tc.name, err)
						done <- nil
					case <-time.After(50 * time.Millisecond):
					}
				}); err != nil {
					t.Fatal(err)
				}
				if code, answer := upload(strings.NewReader(file)); code != 200 {
					t.Errorf("%s while it was stored: %d %s", tc.name, code, answer)
				}
				if !started {
					t.Fatalf("%s: the upload was stored without the callback", tc.name)
				}
				if err := <-done; err != nil {
					t.Errorf("%s: %v", tc.name, err)
				}
				want := int64(1)
				if tc.name == "account deleted" {
					want = 0
				}
				if n := blobs(); n != want {
					t.Errorf("%s while it was stored: %d blobs are left, want %d", tc.name, n, want)
				}
				if code, answer := upload(strings.NewReader(file)); code != tc.code || tc.answer != "" && answer != tc.answer {
					t.Errorf("%s, uploading again: %d %s", tc.name, code, answer)
				}
			}
		}
	})
}
