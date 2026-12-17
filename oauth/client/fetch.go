package client

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// maxDocumentBytes is the reference's limit on a metadata or JWKS response.
const maxDocumentBytes = 512 * 1024

// withoutRedirects returns a copy of cli that hands redirect responses back
// instead of following them. cli itself is shared and stays as it is.
func withoutRedirects(cli *http.Client) *http.Client {
	c := *cli
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// checkFetchable refuses URLs that can't be a client's site, with the reference's
// reasons (fetch-request.ts). It is not the SSRF guard: that is in the HTTP
// client, and looks at the address a name resolves to.
func checkFetchable(u *webURL) error {
	switch {
	case u.scheme != "https":
		return &documentError{reason: `Forbidden protocol "` + u.scheme + `:"`}
	case u.port != "":
		return &documentError{reason: "Custom https: ports not allowed"}
	case u.isIP():
		return &documentError{reason: "Invalid hostname"}
	case u.credentials != "":
		return &documentError{reason: "Invalid URL"}
	}
	for _, name := range []string{"example.com", "example.org", "example.net", "googleusercontent.com"} {
		if u.host == name || strings.HasSuffix(u.host, "."+name) {
			return &documentError{reason: "Forbidden hostname"}
		}
	}
	return nil
}

// fetchDocument GETs a client's metadata or JWKS.
//
// A client is the URL its metadata is served from, so a redirect is an error, as
// in the reference (redirect: 'error'). If one were followed, an open redirect on
// any site would let an attacker's document speak for that site.
//
// For the same reason the response has to be application/json: a site that lets
// its users upload files or post pages must not be made a client by one of them.
// requireType refuses a response that does not give a type at all.
func (cm *Manager) fetchDocument(ctx context.Context, u *webURL, requireType bool) ([]byte, error) {
	if err := checkFetchable(u); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.href(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")

	resp, err := cm.cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.ContentLength > maxDocumentBytes {
		return nil, &documentError{reason: "Response too large"}
	}
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return nil, &documentError{reason: "unexpected redirect", cause: fmt.Errorf("%d to %q", resp.StatusCode, resp.Header.Get("Location"))}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, &documentError{reason: http.StatusText(resp.StatusCode), cause: fmt.Errorf("status %d", resp.StatusCode)}
	}

	mime, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	if mime = strings.TrimSpace(mime); mime == "" && requireType {
		return nil, &documentError{reason: "Missing response Content-Type header"}
	} else if mime != "" && !strings.EqualFold(mime, "application/json") {
		return nil, &documentError{reason: "Unexpected response Content-Type (" + mime + ")"}
	}

	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDocumentBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading the response: %w", err)
	}
	if len(b) > maxDocumentBytes {
		return nil, &documentError{reason: "Response too large"}
	}
	return b, nil
}
