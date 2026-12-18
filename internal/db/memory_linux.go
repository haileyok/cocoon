package db

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// memoryRoom returns how many bytes this process and the page cache can still take
// without swapping: what the system has left, or less if a control group (a
// container's limit) allows less. What the page cache holds counts as room, since the
// system gives it up when it needs it. root is "/" but in tests.
func memoryRoom(root string) (int64, error) {
	room, known := int64(math.MaxInt64), false
	limit := func(n int64) { room, known = min(room, max(n, 0)), true }

	if kb, ok := memoryField(filepath.Join(root, "proc/meminfo"), "MemAvailable:"); ok {
		limit(kb << 10)
	}
	groups, err := os.ReadFile(filepath.Join(root, "proc/self/cgroup"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	for line := range strings.Lines(string(groups)) {
		// "0::/a/b" with version 2, "4:memory:/a/b" with version 1.
		id, rest, _ := strings.Cut(strings.TrimSpace(line), ":")
		controllers, group, _ := strings.Cut(rest, ":")
		v := cgroup2
		if id != "0" || controllers != "" {
			if !strings.Contains(","+controllers+",", ",memory,") {
				continue
			}
			v = cgroup1
		}
		// A container often sees its own group at the top, whatever the name says. And
		// each group's limit counts for those in it.
		for dir := path.Clean("/" + group); ; dir = path.Dir(dir) {
			left, ok, err := v.room(filepath.Join(root, v.mount, dir))
			if err != nil {
				return 0, err
			}
			if ok {
				limit(left)
			}
			if dir == "/" {
				break
			}
		}
	}
	if !known {
		return 0, errors.New("can't tell how much memory is available")
	}
	return room, nil
}

// cgroupFiles are the names of a cgroup version's files.
type cgroupFiles struct {
	mount  string
	limits []string
	used   string
	cached []string // in memory.stat
}

var (
	cgroup2 = cgroupFiles{"sys/fs/cgroup", []string{"memory.max", "memory.high"}, "memory.current", []string{"active_file", "inactive_file"}}
	cgroup1 = cgroupFiles{"sys/fs/cgroup/memory", []string{"memory.limit_in_bytes"}, "memory.usage_in_bytes", []string{"total_active_file", "total_inactive_file"}}
)

// room returns what is left in the group at dir. ok is false if it has no limit.
func (c cgroupFiles) room(dir string) (left int64, ok bool, err error) {
	left = math.MaxInt64
	for _, name := range c.limits {
		n, err := memoryNumber(filepath.Join(dir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return 0, false, err
		}
		left = min(left, n)
	}
	if left > math.MaxInt64/2 { // "max", or what version 1 has for it
		return 0, false, nil
	}
	used, err := memoryNumber(filepath.Join(dir, c.used))
	if err != nil {
		return 0, false, err
	}
	left -= used
	for _, name := range c.cached {
		n, ok := memoryField(filepath.Join(dir, "memory.stat"), name)
		if ok {
			left += n
		}
	}
	return left, true, nil
}

func memoryNumber(file string) (int64, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return 0, err
	}
	s := strings.TrimSpace(string(b))
	if s == "max" {
		return math.MaxInt64, nil
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", file, err)
	}
	return int64(min(n, math.MaxInt64)), nil
}

// memoryField returns the number after name in a file with a name and a number in
// each line.
func memoryField(file, name string) (int64, bool) {
	b, err := os.ReadFile(file)
	if err != nil {
		return 0, false
	}
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == name {
			n, err := strconv.ParseInt(f[1], 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}
