package main

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// serverSample is what the server process has used so far, read from /proc
// and its metrics listener.
type serverSample struct {
	at           time.Time
	userS, sysS  float64
	writeBytes   float64
	readBytes    float64
	mallocs      float64
	allocBytes   float64
	gcCPUS       float64 // runtime's own estimate, without idle marking
	gcCycles     float64
	gcPauseS     float64
	uptimeS      float64
	gomaxprocs   float64
	hasRuntimeMs bool
}

// serverWatch measures the server process between start and stop.
type serverWatch struct {
	pid     int
	metrics string
	walPath string
	first   serverSample

	stopPoll context.CancelFunc
	polled   sync.WaitGroup
	maxWAL   int64
}

// startServerWatch takes the first sample, resets the process's peak RSS and
// polls the WAL's size. pid 0 disables it.
func startServerWatch(pid int, metrics, walPath string) *serverWatch {
	if pid == 0 {
		return nil
	}
	w := &serverWatch{pid: pid, metrics: metrics, walPath: walPath}
	// "5" resets VmHWM to the current RSS (proc(5)).
	_ = os.WriteFile(fmt.Sprintf("/proc/%d/clear_refs", pid), []byte("5"), 0o200)
	w.first = w.sample()
	ctx, cancel := context.WithCancel(context.Background())
	w.stopPoll = cancel
	w.polled.Go(func() {
		tk := time.NewTicker(100 * time.Millisecond)
		defer tk.Stop()
		for {
			if st, err := os.Stat(walPath); err == nil && st.Size() > w.maxWAL {
				w.maxWAL = st.Size()
			}
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
			}
		}
	})
	return w
}

// stop returns the resources used since the start, per ok operation where
// that makes sense.
func (w *serverWatch) stop(ok int64) map[string]float64 {
	last := w.sample()
	w.stopPoll()
	w.polled.Wait()
	n := float64(max(ok, 1))
	wall := last.at.Sub(w.first.at).Seconds()
	cpu := last.userS + last.sysS - w.first.userS - w.first.sysS
	out := map[string]float64{
		"cpuCores":          cpu / wall,
		"cpuMsPerOp":        cpu * 1000 / n,
		"userMsPerOp":       (last.userS - w.first.userS) * 1000 / n,
		"sysMsPerOp":        (last.sysS - w.first.sysS) * 1000 / n,
		"diskWriteKBPerOp":  (last.writeBytes - w.first.writeBytes) / 1024 / n,
		"diskWriteMBPerSec": (last.writeBytes - w.first.writeBytes) / 1e6 / wall,
		"diskReadMB":        (last.readBytes - w.first.readBytes) / 1e6,
		"maxWALMB":          float64(w.maxWAL) / 1e6,
	}
	for k, v := range procStatus(w.pid) {
		out[k] = v
	}
	if last.hasRuntimeMs && w.first.hasRuntimeMs {
		out["allocsPerOp"] = (last.mallocs - w.first.mallocs) / n
		out["allocKBPerOp"] = (last.allocBytes - w.first.allocBytes) / 1024 / n
		out["gcCyclesPerSec"] = (last.gcCycles - w.first.gcCycles) / wall
		out["gcPauseMsTotal"] = (last.gcPauseS - w.first.gcPauseS) * 1000
		if cpu > 0 {
			out["gcCPUShare"] = (last.gcCPUS - w.first.gcCPUS) / cpu
		}
	}
	return out
}

func (w *serverWatch) sample() serverSample {
	s := serverSample{at: time.Now()}
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", w.pid)); err == nil {
		// Fields after the parenthesised command name; utime is field 14.
		f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
		u, _ := strconv.ParseFloat(f[11], 64)
		sy, _ := strconv.ParseFloat(f[12], 64)
		s.userS, s.sysS = u/100, sy/100 // USER_HZ is 100 on Linux
	}
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/io", w.pid)); err == nil {
		for line := range strings.Lines(string(b)) {
			k, v, _ := strings.Cut(strings.TrimSpace(line), ": ")
			n, _ := strconv.ParseFloat(v, 64)
			switch k {
			case "write_bytes":
				s.writeBytes = n
			case "read_bytes":
				s.readBytes = n
			}
		}
	}
	if w.metrics != "" {
		w.memStats(&s)
	}
	return s
}

// memStats reads runtime.MemStats from the end of the text heap profile,
// the only place net/http/pprof prints GCCPUFraction.
func (w *serverWatch) memStats(s *serverSample) {
	resp, err := http.Get(w.metrics + "/debug/pprof/heap?debug=1")
	if err != nil {
		return
	}
	defer resp.Body.Close()
	var frac float64
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(nil, 16<<20)
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimPrefix(sc.Text(), "# "), " = ")
		if !ok {
			continue
		}
		n, _ := strconv.ParseFloat(v, 64)
		switch k {
		case "Mallocs":
			s.mallocs, s.hasRuntimeMs = n, true
		case "TotalAlloc":
			s.allocBytes = n
		case "NumGC":
			s.gcCycles = n
		case "GCCPUFraction":
			frac = n
		}
	}
	m := promValues(w.metrics+"/metrics", "go_sched_gomaxprocs_threads", "process_start_time_seconds", "go_gc_duration_seconds_sum")
	s.gomaxprocs = m["go_sched_gomaxprocs_threads"]
	s.gcPauseS = m["go_gc_duration_seconds_sum"]
	if start := m["process_start_time_seconds"]; start > 0 {
		s.uptimeS = float64(time.Now().UnixNano())/1e9 - start
	}
	s.gcCPUS = frac * s.uptimeS * s.gomaxprocs
}

func promValues(url string, names ...string) map[string]float64 {
	out := map[string]float64{}
	resp, err := http.Get(url)
	if err != nil {
		return out
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(nil, 16<<20)
	for sc.Scan() {
		for _, n := range names {
			if v, ok := strings.CutPrefix(sc.Text(), n+" "); ok {
				out[n], _ = strconv.ParseFloat(v, 64)
			}
		}
	}
	return out
}

func procStatus(pid int) map[string]float64 {
	out := map[string]float64{}
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	for line := range strings.Lines(string(b)) {
		k, v, _ := strings.Cut(line, ":")
		n, _ := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 64)
		switch k {
		case "VmHWM":
			out["peakRSSMB"] = n / 1024
		case "VmRSS":
			out["rssMB"] = n / 1024
		case "Threads":
			out["threads"] = n
		}
	}
	return out
}
