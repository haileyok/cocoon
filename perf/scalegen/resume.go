package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/haileyok/cocoon/perf/internal/pclient"
	"github.com/jcalabro/atmos/cbor"
)

// A large set takes an hour or more. Its two halves can be made one after the
// other: the reference's stores with the spill, and cocoon's database from the
// spill. Everything that the second needs of the first is in files.

var errStopped = errors.New("stopped; -resume goes on from here")

// progress is how far cocoon's database is. It is saved only when the writer
// stops: without a journal, a database is whole only once it is closed.
type progress struct {
	Part, Commit int // what comes next in the spill
	Commits      int
	Next         int64 // the next event's seq in cocoon
	Blobs        int64 // rows
	Events       int
	Password     string // hashed
}

const progressName = "progress.json"

// load forgets what it read: a run that is killed leaves no usable database.
func (p *progress) load(dir string) (bool, error) {
	path := filepath.Join(dir, progressName)
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if err := json.Unmarshal(b, p); err != nil {
		return false, err
	}
	log.Printf("going on after %d commits", p.Commits)
	return true, os.Remove(path)
}

func (p *progress) save(dir string) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	log.Printf("saved %d commits", p.Commits)
	return os.WriteFile(filepath.Join(dir, progressName), b, 0o644)
}

// madeAt finds the time that a set was made for, which all its times follow
// from, in the reference's directory.
func madeAt(p params, refState string) (time.Time, error) {
	f, err := os.Open(filepath.Join(refState, "plc-ops.jsonl"))
	if err != nil {
		return time.Time{}, err
	}
	defer f.Close()
	m := newModel(p)
	byDID := make(map[string]*account, len(m.accts))
	for i := range m.accts {
		byDID[m.accts[i].did] = &m.accts[i]
	}
	var by time.Duration
	lines := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for ; sc.Scan(); lines++ {
		var l struct {
			DID       string
			CreatedAt time.Time
		}
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			return time.Time{}, err
		}
		a := byDID[l.DID]
		if a == nil {
			return time.Time{}, fmt.Errorf("%s is not in this population: are the flags the same?", l.DID)
		}
		d := l.CreatedAt.Sub(time.UnixMicro(a.createdAt()))
		if lines > 0 && d != by {
			return time.Time{}, fmt.Errorf("%s was made at another time: are the flags the same?", l.DID)
		}
		by = d
	}
	if lines != len(m.accts) {
		return time.Time{}, fmt.Errorf("%d accounts in the directory, want %d", lines, len(m.accts))
	}
	return p.Now.Add(by), sc.Err()
}

// readOutcomes reads what became of each account from the reference's files.
func (m *model) readOutcomes(refState string) ([]*outcome, error) {
	seed, err := pclient.LoadSeed(filepath.Join(refState, "seed.json"))
	if err != nil {
		return nil, err
	}
	db, err := openDatabase(filepath.Join(refState, "data", "account.sqlite"), 1<<16)
	if err != nil {
		return nil, err
	}
	roots, err := db.strings("SELECT did || ' ' || cid || ' ' || rev FROM repo_root")
	if err != nil {
		return nil, err
	}
	if err := db.close(); err != nil {
		return nil, err
	}
	byDID := make(map[string]*outcome, len(seed.Accounts))
	for _, a := range seed.Accounts {
		byDID[a.DID] = &outcome{records: a.Records, sample: a.Sample, blobs: seed.Blobs[a.DID]}
	}
	for _, r := range roots {
		f := strings.Fields(r)
		o := byDID[f[0]]
		if o == nil || len(f) != 3 {
			return nil, fmt.Errorf("unexpected root %q", r)
		}
		if o.root, err = cbor.ParseCIDString(f[1]); err != nil {
			return nil, err
		}
		o.rev = f[2]
	}
	out := make([]*outcome, len(m.accts))
	for i := range m.accts {
		if out[i] = byDID[m.accts[i].did]; out[i] == nil || out[i].rev == "" {
			return nil, fmt.Errorf("nothing is known of %s", m.accts[i].did)
		}
	}
	return out, nil
}
