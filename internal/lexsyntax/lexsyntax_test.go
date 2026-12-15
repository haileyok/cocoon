package lexsyntax

import (
	"strings"
	"testing"
)

func TestURI(t *testing.T) {
	for in, ok := range map[string]bool{
		"https://example.com/a?b=c#d":        true,
		"at://did:plc:abc/x.y/z":             true,
		"dns:example.com":                    true,
		"a.b-c:x":                            true,
		"":                                   false,
		"HTTPS://example.com":                false,
		"h1ttps://example.com":               false,
		"https://exa mple.com":               false,
		"https://exémple.com":                false,
		"https:":                             false,
		"https://example.com\n":              false,
		"a" + strings.Repeat("b", 80) + ":x": true,
		"a" + strings.Repeat("b", 81) + ":x": false,
		"x:" + strings.Repeat("y", 8190):     true,
		"x:" + strings.Repeat("y", 8191):     false,
	} {
		if got := ValidURI(in) == nil; got != ok {
			t.Errorf("ValidURI(%q) ok=%v, want %v", in, got, ok)
		}
	}
}

func TestLanguage(t *testing.T) {
	for in, ok := range map[string]bool{
		"en":                             true,
		"ja-JP":                          true,
		"i-klingon":                      true,
		"zh-Hant-TW":                     true,
		"ja-K":                           true,
		"":                               false,
		"EN":                             false,
		"jaja":                           false,
		"e":                              false,
		"en-":                            false,
		"en_US":                          false,
		"en-" + strings.Repeat("a", 125): true,
		"en-" + strings.Repeat("a", 126): false,
	} {
		if got := ValidLanguage(in) == nil; got != ok {
			t.Errorf("ValidLanguage(%q) ok=%v, want %v", in, got, ok)
		}
	}
}
