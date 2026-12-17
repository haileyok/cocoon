package client

import (
	"context"
	"fmt"
	"io"
	"net/http"
)

// withoutRedirects returns a copy of cli that hands redirect responses back
// instead of following them. cli itself is shared and stays as it is.
func withoutRedirects(cli *http.Client) *http.Client {
	c := *cli
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// fetchDocument GETs a client's metadata or JWKS.
//
// A client is the URL its metadata is served from, so a redirect is an error, as
// in the reference (redirect: 'error'). If one were followed, an open redirect on
// any site would let an attacker's document speak for that site.
func (cm *Manager) fetchDocument(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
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

	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return nil, &documentError{reason: "unexpected redirect", cause: fmt.Errorf("%d to %q", resp.StatusCode, resp.Header.Get("Location"))}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, &documentError{reason: http.StatusText(resp.StatusCode), cause: fmt.Errorf("status %d", resp.StatusCode)}
	}

	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading the response: %w", err)
	}
	return b, nil
}
