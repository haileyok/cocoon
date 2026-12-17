package scopes

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/haileyok/cocoon/internal/outbound"
	"github.com/haileyok/cocoon/metrics"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestLexiconClientIsInstrumented(t *testing.T) {
	plc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(plc.Close)
	c := newLexiconHTTPClient(plc.URL)
	count := func(host, result string) float64 {
		return testutil.ToFloat64(metrics.OutboundRequests.WithLabelValues(outbound.ServiceLexicon, host, "GET", result))
	}

	host := outbound.HostLabel(plc.URL)
	before := count(host, "2xx")
	resp, err := c.Get(plc.URL + "/did:plc:oisofpd7lj26yvgiivf3lxsi")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if d := count(host, "2xx") - before; d != 1 {
		t.Fatalf("configured PLC lookups moved by %v, want 1", d)
	}

	// Anything else is a host named by a DID document or DNS record.
	before = count(outbound.OtherHost, outbound.ResultOther)
	if resp, err := c.Get("https://127.0.0.1/xrpc/com.atproto.repo.getRecord"); err == nil {
		resp.Body.Close()
		t.Fatal("IP literal lexicon fetch accepted")
	}
	if d := count(outbound.OtherHost, outbound.ResultOther) - before; d != 1 {
		t.Fatalf("other-host lexicon fetches moved by %v, want 1", d)
	}
}
