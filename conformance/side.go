package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Side is one of the two servers under test.
type Side struct {
	Name string // "a" or "b"
	Kind string // "ref" or "cocoon"
	Base string // http://127.0.0.1:port
	Host string // a.zz, the public hostname
	Dir  string // its state directory
	http *http.Client
	hose *hose
}

// env is what both sides share: the PLC directory and the fake internet.
type env struct {
	plc, control, admin, zone string
	sides                     [2]*Side

	mu   sync.Mutex
	keys map[string]map[string]string // did -> method -> multikey
}

func newSide(name, kind, base, zone, dir string) *Side {
	return &Side{
		Name: name, Kind: kind, Base: base, Host: name + "." + zone, Dir: dir,
		http: &http.Client{
			Timeout: 60 * time.Second,
			Transport: &http.Transport{
				DisableCompression: true, // show content-encoding as sent
				DialContext:        (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// keyFor returns a key from a DID's document, for checking signatures.
func (e *env) keyFor(did, method string) (string, bool) {
	e.mu.Lock()
	m, ok := e.keys[did]
	e.mu.Unlock()
	if ok && m[method] != "" {
		return m[method], true
	}
	doc, err := e.didData(did)
	if err != nil {
		return "", false
	}
	m = map[string]string{}
	vms, _ := doc["verificationMethods"].(map[string]any)
	for k, v := range vms {
		m[k], _ = v.(string)
	}
	e.mu.Lock()
	e.keys[did] = m
	e.mu.Unlock()
	return m[method], m[method] != ""
}

// forgetKey drops a cached DID document, after a step that changed it.
func (e *env) forgetKey(did string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.keys, did)
}

func (e *env) didData(did string) (map[string]any, error) {
	v, err := getJSON(e.plc + "/" + did + "/data")
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("unexpected PLC data for %s", did)
	}
	return m, nil
}

func getJSON(u string) (any, error) {
	resp, err := http.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: %d %s", u, resp.StatusCode, b)
	}
	return parseJSON(b)
}

func (e *env) post(path string, body any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	resp, err := http.Post(e.control+path, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		msg, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("confnet %s: %d %s", path, resp.StatusCode, msg)
	}
	return nil
}

// Upstream is a response programmed into confnet.
type Upstream struct {
	Host    string      `json:"host"`
	Method  string      `json:"method,omitempty"`
	Path    string      `json:"path"`
	Status  int         `json:"status"`
	Headers http.Header `json:"headers,omitempty"`
	Body    []byte      `json:"body,omitempty"`
	Hangup  bool        `json:"hangup,omitempty"`
	DelayMs int         `json:"delayMs,omitempty"`
}

type capture struct {
	Host, Scheme, Method, Path, Query string
	Headers                           http.Header
	Length                            int64
	Body                              []byte
}

func (e *env) drainCaptures() ([]capture, error) {
	resp, err := http.Get(e.control + "/captures?drain=1")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out []capture
	return out, json.NewDecoder(resp.Body).Decode(&out)
}

type mail struct {
	To   []string
	Data string
}

// waitMail returns the newest mail to addr, waiting for it to arrive, and
// forgets all mail to addr.
func (e *env) waitMail(addr string, match func(string) bool) (string, error) {
	for range 60 {
		resp, err := http.Get(e.control + "/mail?to=" + url.QueryEscape(addr))
		if err != nil {
			return "", err
		}
		var ms []mail
		err = json.NewDecoder(resp.Body).Decode(&ms)
		resp.Body.Close()
		if err != nil {
			return "", err
		}
		for i := len(ms) - 1; i >= 0; i-- {
			if match(ms[i].Data) {
				_, err := http.Get(e.control + "/mail?drain=1&to=" + url.QueryEscape(addr))
				return ms[i].Data, err
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return "", fmt.Errorf("no matching mail to %s", addr)
}

// response is what a side answered, before normalization.
type response struct {
	Status  int
	Headers http.Header
	Raw     []byte
	Body    any // decoded by content type
	Err     error
	ups     []capture
}

func (s *Side) send(method, target string, hdr http.Header, body []byte, hasBody bool) *response {
	var rd io.Reader
	if hasBody {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, s.Base+target, rd)
	if err != nil {
		return &response{Err: err}
	}
	req.Host = s.Host
	req.Header = hdr
	if h := hdr.Get("Host"); h != "" {
		req.Host = h // net/http ignores the header
		hdr.Del("Host")
	}
	resp, err := s.http.Do(req)
	if err != nil {
		return &response{Err: err}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return &response{Status: resp.StatusCode, Headers: resp.Header, Raw: b, Err: err}
}

func lower(h http.Header) map[string][]string {
	out := map[string][]string{}
	for k, v := range h {
		out[strings.ToLower(k)] = v
	}
	return out
}
