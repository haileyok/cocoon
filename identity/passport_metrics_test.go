package identity

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/haileyok/cocoon/internal/outbound"
	"github.com/haileyok/cocoon/metrics"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func outboundCount(service, host, method, result string) float64 {
	return testutil.ToFloat64(metrics.OutboundRequests.WithLabelValues(service, host, method, result))
}

func TestPassportDefaultClientsAreInstrumented(t *testing.T) {
	const did = "did:plc:oisofpd7lj26yvgiivf3lxsi"
	plc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"id":"` + did + `"}`))
	}))
	t.Cleanup(plc.Close)

	p := NewPassport(nil, NewMemCache(10), WithPlcURL(plc.URL))

	// The configured PLC directory is a trusted host.
	plcHost := outbound.HostLabel(plc.URL)
	before := outboundCount(outbound.ServicePLC, plcHost, "GET", "2xx")
	if _, err := p.FetchDocLive(t.Context(), did); err != nil {
		t.Fatal(err)
	}
	if d := outboundCount(outbound.ServicePLC, plcHost, "GET", "2xx") - before; d != 1 {
		t.Fatalf("plc lookups moved by %v, want 1", d)
	}

	// did:web hosts are chosen by whoever made the DID, so they are "other".
	// localhost is refused by the SSRF policy.
	before = outboundCount(outbound.ServiceIdentity, outbound.OtherHost, "GET", outbound.ResultBlocked)
	if _, err := p.FetchDocLive(t.Context(), "did:web:localhost"); err == nil {
		t.Fatal("did:web:localhost resolved")
	}
	if d := outboundCount(outbound.ServiceIdentity, outbound.OtherHost, "GET", outbound.ResultBlocked) - before; d != 1 {
		t.Fatalf("blocked identity lookups moved by %v, want 1", d)
	}
}
