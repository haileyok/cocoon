package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// Another site can't sign the user out: not with a link or image (GET), and
// not with a form posted from its own origin.
func TestSignoutNeedsASameOriginPost(t *testing.T) {
	s, acct, cookie := manageServer(t)
	signedIn := func() bool {
		return browserDo(s, cookie, "GET", "/account", nil).Code == http.StatusOK
	}
	if !signedIn() {
		t.Fatal("control: not signed in")
	}

	// The browser keeps whatever session cookie a response sets.
	w := browserDo(s, cookie, "GET", "/account/signout", nil)
	cookie = sessionCookieFrom(s, w, cookie)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET signout: %d, want 405", w.Code)
	}
	for _, origin := range []string{"https://evil.example", "null"} {
		r := httptest.NewRequest("POST", "/account/signout", nil)
		r.Header.Set("Origin", origin)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		cookie = sessionCookieFrom(s, w, cookie)
		if w.Code != http.StatusForbidden {
			t.Errorf("POST from %s: %d, want 403", origin, w.Code)
		}
	}
	if !signedIn() {
		t.Fatal("signed out by a cross-site request")
	}

	w = sameOriginPost(s, cookie, "/account/signout", url.Values{"did": {acct.Did}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("same-origin signout: %d", w.Code)
	}
	cookie = sessionCookieFrom(s, w, cookie)
	if signedIn() {
		t.Fatal("still signed in after signing out")
	}
}
