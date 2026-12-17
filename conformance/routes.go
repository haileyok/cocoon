package main

import (
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// routes is which server registers what, read from both sources, so a new
// route shows up here without anyone updating a list.
type routes struct {
	Both       []string `json:"both"`
	OnlyRef    []string `json:"onlyRef"`
	OnlyCocoon []string `json:"onlyCocoon"`
}

var (
	reRefAdd     = regexp.MustCompile(`server\.add\(\s*((?:com|app|tools|chat|internal)\.[A-Za-z.]+)`)
	reRefRouter  = regexp.MustCompile(`(?:router|route)\.(get|post|options|put|delete|use)\(\s*'(/[^']*)'`)
	reRefEntry   = regexp.MustCompile(`'(/(?:oauth|\.well-known|account)[^']*)'`)
	reEcho       = regexp.MustCompile(`s\.echo\.(GET|POST|PUT|DELETE)\("([^"]+)"(?:\+([A-Za-z]+))?`)
	reEchoQuery  = regexp.MustCompile(`(?:\b(?:query|procedure|method|handleMethod)\(|NSID: *)"([a-zA-Z.]+)"`)
	reCreateNSID = regexp.MustCompile(`createAgentNSID\s*=\s*"([^"]+)"`)
)

func grepTree(dir string, skip func(string) bool, do func(path, text string)) {
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || skip(p) {
			return nil
		}
		if b, err := os.ReadFile(p); err == nil {
			do(p, string(b))
		}
		return nil
	})
}

// cocoonRoutes finds what one of cocoon's source files registers.
func cocoonRoutes(text string) (out []string) {
	for _, m := range reEcho.FindAllStringSubmatch(text, -1) {
		if m[3] == "" {
			out = append(out, m[2])
		}
	}
	for _, m := range reEchoQuery.FindAllStringSubmatch(text, -1) {
		out = append(out, "/xrpc/"+m[1])
	}
	if m := reCreateNSID.FindStringSubmatch(text); m != nil {
		out = append(out, "/xrpc/"+m[1])
	}
	return out
}

// missed lists the endpoints in our own table that the scan says one server
// lacks. The table holds only what both have, so the scan is wrong, or a route
// is gone. Either way the lists of routes can't be believed.
func (rt *routes) missed() (out []string) {
	for _, e := range endpoints() {
		if !rt.has(e.nsid) {
			out = append(out, fmt.Sprintf("routes: %s was not found in both sources; if it is still there, routes.go doesn't know how it is registered", e.nsid))
		}
	}
	return out
}

func compareRoutes() *routes {
	home := os.Getenv("CONF_HOME")
	if home == "" {
		h, _ := os.UserHomeDir()
		home = filepath.Join(h, "cocoon-perf", "conformance")
	}
	src := os.Getenv("COCOON_SRC")
	if src == "" {
		src = ".."
	}
	ref, ours := map[string]bool{}, map[string]bool{}
	notTS := func(p string) bool { return !strings.HasSuffix(p, ".ts") || strings.HasSuffix(p, ".test.ts") }
	grepTree(filepath.Join(home, "atproto", "packages", "pds", "src"), notTS, func(p, text string) {
		for _, m := range reRefAdd.FindAllStringSubmatch(text, -1) {
			ref["/xrpc/"+m[1]] = true
		}
		for _, m := range reRefRouter.FindAllStringSubmatch(text, -1) {
			ref[m[2]] = true
		}
	})
	grepTree(filepath.Join(home, "atproto", "packages", "oauth", "oauth-provider", "src", "router"), notTS, func(p, text string) {
		for _, m := range reRefEntry.FindAllStringSubmatch(text, -1) {
			ref[m[1]] = true
		}
	})
	notGo := func(p string) bool { return !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") }
	grepTree(filepath.Join(src, "server"), notGo, func(p, text string) {
		for _, k := range cocoonRoutes(text) {
			ours[k] = true
		}
	})
	out := &routes{}
	for _, k := range slices.Sorted(maps.Keys(ref)) {
		if ours[k] {
			out.Both = append(out.Both, k)
		} else {
			out.OnlyRef = append(out.OnlyRef, k)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(ours)) {
		if !ref[k] {
			out.OnlyCocoon = append(out.OnlyCocoon, k)
		}
	}
	return out
}

// has reports whether both servers serve what a step names as its endpoint.
func (rt *routes) has(endpoint string) bool {
	if rt == nil {
		return true
	}
	_, path, ok := strings.Cut(endpoint, " ")
	if !ok {
		path = "/xrpc/" + endpoint
	}
	return slices.Contains(rt.Both, path)
}

func (rt *routes) print(w io.Writer, covered map[string]*coverage) {
	fmt.Fprintf(w, "\n== Routes both servers have: %d\n", len(rt.Both))
	for _, k := range rt.Both {
		ep := strings.TrimPrefix(k, "/xrpc/")
		if covered[ep] == nil && covered["GET "+k] == nil && covered["POST "+k] == nil {
			fmt.Fprintf(w, "  NOT EXERCISED: %s\n", k)
		}
	}
	fmt.Fprintf(w, "\n== Routes only the reference has\n  %s\n", strings.Join(rt.OnlyRef, "\n  "))
	fmt.Fprintf(w, "\n== Routes only cocoon has\n  %s\n", strings.Join(rt.OnlyCocoon, "\n  "))
}
