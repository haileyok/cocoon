package server

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestDescribeServerBlobUploadLimit(t *testing.T) {
	tests := []struct {
		name  string
		limit int64
		want  int64
	}{
		{"configured", 12345, 12345},
		{"default when unset", 0, DefaultBlobUploadLimit},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newTestServer(t)
			s.config.BlobUploadLimit = tt.limit
			e, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.server.describeServer", "", nil)
			if err := s.handleDescribeServer(e); err != nil {
				t.Fatal(err)
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d", rec.Code)
			}
			var resp map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			got, ok := resp["blobUploadLimit"].(float64)
			if !ok || int64(got) != tt.want {
				t.Fatalf("blobUploadLimit = %v, want %d", resp["blobUploadLimit"], tt.want)
			}
		})
	}
}
