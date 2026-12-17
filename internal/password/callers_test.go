package password

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// TestOnlyThisPackageUsesBcrypt fails if anything else in the repository
// imports bcrypt, which is the only way to call it. bcrypt's own comparison
// accepts a password with anything after its 72nd byte, and cannot read what
// Hash stores for a longer one. Tests may use it, and so may perf/, which
// seeds databases.
func TestOnlyThisPackageUsesBcrypt(t *testing.T) {
	const root = "../.."
	files, found := 0, false
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if rel == "perf" || rel != "." && strings.HasPrefix(d.Name(), ".") || d.Name() == "node_modules" || d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		files++
		for _, imp := range f.Imports {
			if imp.Path.Value != `"golang.org/x/crypto/bcrypt"` {
				continue
			}
			if filepath.ToSlash(rel) == "internal/password/password.go" {
				found = true
				continue
			}
			t.Errorf("%s imports bcrypt: use internal/password's Hash and Matches", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !found || files < 100 {
		t.Fatalf("read %d files and found this package's own import: %v. The scan is not looking where it should", files, found)
	}
}
