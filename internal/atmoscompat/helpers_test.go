package atmoscompat

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ipfs/go-cid"
	acbor "github.com/jcalabro/atmos/cbor"
	"github.com/multiformats/go-multihash"
)

func rawCID(b []byte) cid.Cid {
	c, err := cid.NewPrefixV1(cid.Raw, multihash.SHA2_256).Sum(b)
	if err != nil {
		panic(err)
	}
	return c
}

func dagCID(b []byte) cid.Cid {
	c, err := cid.NewPrefixV1(cid.DagCBOR, multihash.SHA2_256).Sum(b)
	if err != nil {
		panic(err)
	}
	return c
}

// toA converts an indigo (go-cid) CID to atmos.
func toA(c cid.Cid) acbor.CID {
	a, err := acbor.ParseCIDBytes(c.Bytes())
	if err != nil {
		panic(err)
	}
	return a
}

// toI converts an atmos CID to go-cid.
func toI(c acbor.CID) cid.Cid {
	cc, err := cid.Cast(c.Bytes())
	if err != nil {
		panic(err)
	}
	return cc
}

// trials scales a randomized test's iteration count down under -short.
func trials(full int, short bool) int {
	if short {
		return max(full/10, 1)
	}
	return full
}

// indigoTestdata lists files with suffix under a directory of the indigo
// module (its interop fixtures).
func indigoTestdata(t *testing.T, dir, suffix string) []string {
	t.Helper()
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/bluesky-social/indigo").Output()
	if err != nil {
		t.Fatalf("locating indigo module: %v", err)
	}
	root := filepath.Join(strings.TrimSpace(string(out)), dir)
	var paths []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(path, suffix) {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatalf("no %s files under %s", suffix, root)
	}
	return paths
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
