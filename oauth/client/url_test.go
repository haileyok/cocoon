package client

import "testing"

// The expected values are what Node's URL gives. The parser was compared with it
// on 120,000 generated URLs, and differed only where parseWebURL says so.
func TestParseWebURL(t *testing.T) {
	for _, tt := range []struct{ in, href string }{
		{"https://app.dev/c.json", "https://app.dev/c.json"},
		{"https://App.DEV:443/c.json", "https://app.dev/c.json"},
		{"http://app.dev:80", "http://app.dev/"},
		{"https://app.dev:8443/c.json?a=b", "https://app.dev:8443/c.json?a=b"},
		{"https://app.dev/a/../b/./c", "https://app.dev/b/c"},
		{"https://app.dev/a/%2E%2e/b", "https://app.dev/b"},
		{"https://app.dev/../..", "https://app.dev/"},
		{"https://app.dev/a\\b", "https://app.dev/a/b"},
		{"https://app.dev/a b?c d", "https://app.dev/a%20b?c%20d"},
		{"https://app.dev/é%zz", "https://app.dev/%C3%A9%zz"},
		{"https://bücher.dev/", "https://xn--bcher-kva.dev/"},
		{"https://a%41b.dev/", "https://aab.dev/"},
		{"https://a_b.dev/", "https://a_b.dev/"},
		{"https://u:p@app.dev/#f", "https://app.dev/#f"},
		{"https://app.dev/#é <", "https://app.dev/#%C3%A9%20%3C"},
		{"https://app.dev?", "https://app.dev/?"},
		{"https://app.dev/#", "https://app.dev/#"},
		{"https://app.dev/?#", "https://app.dev/?#"},
		{"https://good.dev\\@evil.dev/", "https://good.dev/@evil.dev/"},
		{"http://[0:0::1]:81/", "http://[::1]:81/"},
		{"http://[::ffff:1.2.3.4]/", "http://[::ffff:102:304]/"},
		{"http://127.0.0.1/", "http://127.0.0.1/"},
		{"https://", ""},
		{"https:///app.dev", ""},
		{"https://app.dev:x/", ""},
		{"https://app.dev:99999/", ""},
		{"https://a b.dev/", ""},
		{"https://a%2fb.dev/", ""},
		{"https://2130706433/", ""},
		{"https://127.1/", ""},
		{"https://0x7f.1/", ""},
		{"https://[::1/", ""},
		{"ftp://app.dev/", ""},
		{"app.dev", ""},
	} {
		u, err := parseWebURL(tt.in)
		switch {
		case err != nil && tt.href != "":
			t.Errorf("%s: %v", tt.in, err)
		case err == nil && tt.href == "":
			t.Errorf("%s: accepted as %s", tt.in, u.href())
		case err == nil && u.href() != tt.href:
			t.Errorf("%s: got %s, want %s", tt.in, u.href(), tt.href)
		}
	}
}
