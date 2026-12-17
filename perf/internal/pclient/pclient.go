// Package pclient is the small XRPC client the perf seeder and load generator
// share, plus the account file they exchange.
package pclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jcalabro/atmos"
)

// Client talks to one PDS.
type Client struct {
	Base string
	HTTP *http.Client
}

// New returns a client with a connection pool sized for heavy concurrency.
func New(base string, conns int) *Client {
	tr := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:        conns * 2,
		MaxIdleConnsPerHost: conns * 2,
		MaxConnsPerHost:     0,
		IdleConnTimeout:     90 * time.Second,
		DisableCompression:  true,
	}
	return &Client{Base: strings.TrimRight(base, "/"), HTTP: &http.Client{Transport: tr, Timeout: 5 * time.Minute}}
}

// Error is a non-200 XRPC response.
type Error struct {
	Status int
	Body   string
}

func (e *Error) Error() string { return fmt.Sprintf("HTTP %d: %s", e.Status, e.Body) }

// Req describes one call.
type Req struct {
	Method  string // GET or POST
	NSID    string
	Params  url.Values
	Body    any    // JSON-encoded unless RawBody is set
	RawBody []byte // sent as-is with ContentType
	// ContentType for RawBody.
	ContentType string
	Token       string
	Headers     map[string]string
}

// Do performs the call. A 200 response body is decoded into out when out is
// non-nil (or copied into *[]byte when out is a *[]byte); otherwise it is
// drained. It returns the number of response body bytes read.
func (c *Client) Do(ctx context.Context, r Req, out any) (int64, error) {
	u := c.Base + "/xrpc/" + r.NSID
	if len(r.Params) > 0 {
		u += "?" + r.Params.Encode()
	}
	var body io.Reader
	ct := ""
	switch {
	case r.RawBody != nil:
		body = bytes.NewReader(r.RawBody)
		ct = r.ContentType
	case r.Body != nil:
		b, err := json.Marshal(r.Body)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(b)
		ct = "application/json"
	}
	method := r.Method
	if method == "" {
		method = http.MethodGet
		if body != nil {
			method = http.MethodPost
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return 0, err
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if r.Token != "" {
		req.Header.Set("Authorization", "Bearer "+r.Token)
	}
	if r.Token == "" && body != nil {
		// Signing up and in is limited per address.
		req.Header.Set("X-Forwarded-For", AnyIP())
	}
	for k, v := range r.Headers {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return int64(len(b)), &Error{Status: resp.StatusCode, Body: strings.TrimSpace(string(b))}
	}
	switch o := out.(type) {
	case nil:
		return io.Copy(io.Discard, resp.Body)
	case *[]byte:
		b, err := io.ReadAll(resp.Body)
		*o = b
		return int64(len(b)), err
	default:
		cr := &countReader{r: resp.Body}
		err := json.NewDecoder(cr).Decode(out)
		n, _ := io.Copy(io.Discard, cr)
		return cr.n + n, err
	}
}

// AnyIP is another client's address each time. Both servers take a client's
// address from X-Forwarded-For when the request comes from this machine, as
// from a reverse proxy.
func AnyIP() string {
	return fmt.Sprintf("%d.%d.%d.%d", 11+rand.IntN(80), rand.IntN(256), rand.IntN(256), 1+rand.IntN(254))
}

// GetJSON fetches a plain (non-XRPC) path under Base and decodes it.
func (c *Client) GetJSON(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+path, nil)
	if err != nil {
		return err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return &Error{Status: resp.StatusCode, Body: strings.TrimSpace(string(b))}
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// Account is one seeded account.
type Account struct {
	DID      string `json:"did"`
	Handle   string `json:"handle"`
	Password string `json:"password"`
	// Kind is "normal", or "big" for the very large repos.
	Kind    string `json:"kind"`
	Records int    `json:"records"`
	// Weight is how often the load generator chooses the account, compared
	// with the others. If no account has one, all are equally likely.
	Weight float64 `json:"weight,omitempty"`
	// AccessJwt is a token made in advance. The load generator doesn't sign in
	// accounts that have one.
	AccessJwt string `json:"accessJwt,omitempty"`
	// Refresh is a refresh token of a session that the seeder opened. It spares
	// Login the password check, which takes longer than a run when there are
	// many accounts.
	Refresh string `json:"refresh,omitempty"`
	// Sample is a few of its records, each as collection, rkey and CID. Those
	// are read back if given, else what listRecords answers.
	Sample [][3]string `json:"sample,omitempty"`
	// Token is AccessJwt or what Login got; not saved.
	Token string `json:"-"`
}

// Space is one seeded space: its URI, authority and members (DIDs).
type Space struct {
	URI       string   `json:"uri"`
	Authority string   `json:"authority"`
	Members   []string `json:"members"`
	// Collection the members' records were written to.
	Collection string `json:"collection"`
	Records    int    `json:"recordsPerMember"`
}

// Seed is the file the seeder writes and the load generator reads.
type Seed struct {
	Accounts []*Account `json:"accounts"`
	Spaces   []*Space   `json:"spaces"`
	// Blobs are CIDs of uploaded blobs, keyed by owner DID.
	Blobs map[string][]string `json:"blobs"`
}

func LoadSeed(path string) (*Seed, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Seed
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func (s *Seed) Save(path string) error {
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Login creates a password session and stores the access token.
func (c *Client) Login(ctx context.Context, a *Account) error {
	var out struct{ AccessJwt, RefreshJwt string }
	if a.Refresh != "" {
		_, err := c.Do(ctx, Req{Method: http.MethodPost, NSID: "com.atproto.server.refreshSession", Token: a.Refresh}, &out)
		if err == nil {
			a.Token, a.Refresh = out.AccessJwt, out.RefreshJwt
			return nil
		}
		var refused *Error
		if !errors.As(err, &refused) {
			return fmt.Errorf("refreshSession %s: %w", a.Handle, err)
		}
	}
	_, err := c.Do(ctx, Req{NSID: "com.atproto.server.createSession", Body: map[string]string{"identifier": a.DID, "password": a.Password}}, &out)
	if err != nil {
		return fmt.Errorf("createSession %s: %w", a.Handle, err)
	}
	a.Token, a.Refresh = out.AccessJwt, out.RefreshJwt
	return nil
}

// TIDs hands out unique, increasing TIDs across goroutines.
type TIDs struct{ last atomic.Int64 }

func (t *TIDs) Next() string {
	for {
		now := time.Now().UnixMicro()
		prev := t.last.Load()
		if now <= prev {
			now = prev + 1
		}
		if t.last.CompareAndSwap(prev, now) {
			return atmos.NewTID(now, 7).String()
		}
	}
}
