package legacyrepo

import (
	"bytes"
	"flag"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"strconv"
	"testing"
	"unicode"
	"unicode/utf8"
)

// The server package's tests compare cocoon against this baseline too, but
// the cocoon module cannot import the compat module. They use a mechanical
// copy, server/legacyrepo_baseline_test.go, in which every top-level name X
// becomes lrepoX and ipfscompat.F becomes ipfscompatF (a test helper in
// package server). TestServerCopyIsCurrent keeps that copy identical to this
// package; regenerate it with:
//
//	cd compat && go test ./atmoscompat/legacyrepo -run TestServerCopyIsCurrent -update-server-copy
var updateServerCopy = flag.Bool("update-server-copy", false, "rewrite server/legacyrepo_baseline_test.go")

var ipfscompatSelector = regexp.MustCompile(`\bipfscompat\.([A-Za-z]+)`)

const serverCopyPath = "../../../server/legacyrepo_baseline_test.go"

func TestServerCopyIsCurrent(t *testing.T) {
	want := serverCopy(t)
	if *updateServerCopy {
		if err := os.WriteFile(serverCopyPath, want, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(serverCopyPath)
	if err != nil {
		t.Fatalf("read server copy: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s is out of date with legacyrepo.go; regenerate it with -update-server-copy", serverCopyPath)
	}
}

func serverCopy(t *testing.T) []byte {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "legacyrepo.go", nil, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}

	renamed := map[*ast.Object]string{}
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil {
				renamed[d.Name.Obj] = prefixed(d.Name.Name)
			}
		case *ast.GenDecl:
			for _, s := range d.Specs {
				switch s := s.(type) {
				case *ast.TypeSpec:
					renamed[s.Name.Obj] = prefixed(s.Name.Name)
				case *ast.ValueSpec:
					for _, n := range s.Names {
						renamed[n.Obj] = prefixed(n.Name)
					}
				}
			}
		}
	}
	if len(renamed) < 10 {
		t.Fatalf("found only %d top-level declarations; parser misuse?", len(renamed))
	}

	ipfscompatUses := 0
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.Ident:
			if n.Obj != nil {
				if name, ok := renamed[n.Obj]; ok {
					n.Name = name
				}
			}
		case *ast.SelectorExpr:
			if x, ok := n.X.(*ast.Ident); ok && x.Name == "ipfscompat" && x.Obj == nil {
				ipfscompatUses++
			}
		}
		return true
	})
	if ipfscompatUses == 0 {
		t.Fatal("no ipfscompat uses rewritten; the copy would not compile")
	}

	// Drop the ipfscompat import; the helpers live in package server.
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.IMPORT {
			continue
		}
		specs := g.Specs[:0]
		for _, s := range g.Specs {
			p, _ := strconv.Unquote(s.(*ast.ImportSpec).Path.Value)
			if p != "github.com/haileyok/cocoon/compat/ipfscompat" {
				specs = append(specs, s)
			}
		}
		g.Specs = specs
	}
	f.Name.Name = "server"
	comments := f.Comments[:0]
	for _, c := range f.Comments {
		if c != f.Doc {
			comments = append(comments, c)
		}
	}
	f.Comments, f.Doc = comments, nil

	var buf bytes.Buffer
	if err := format.Node(&buf, fset, f); err != nil {
		t.Fatal(err)
	}
	// Replace ipfscompat.F with the package-server helper ipfscompatF.
	out := ipfscompatSelector.ReplaceAllString(buf.String(), "ipfscompat$1")
	header := "// Code generated from compat/atmoscompat/legacyrepo/legacyrepo.go by\n" +
		"// TestServerCopyIsCurrent in that package. DO NOT EDIT.\n//\n" +
		"// It is the frozen pre-Step-5 repository baseline (indigo atproto/repo),\n" +
		"// copied into package server because the cocoon module cannot import the\n" +
		"// compat module. Top-level names X are renamed lrepoX.\n\n"
	src, err := format.Source([]byte(header + out))
	if err != nil {
		t.Fatalf("format generated copy: %v\n%s", err, out)
	}
	return src
}

func prefixed(name string) string {
	r, n := utf8.DecodeRuneInString(name)
	return "lrepo" + string(unicode.ToUpper(r)) + name[n:]
}
