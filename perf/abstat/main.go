// Command abstat summarises the runs perf/ab.sh wrote: the mean and spread of
// each figure per build and workload, and the change from the first build.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type result struct {
	OKPerSec    float64 `json:"okPerSec"`
	TotalErrors int64   `json:"totalErrors"`
	Ops         []struct {
		Op     string  `json:"op"`
		Count  int     `json:"count"`
		P50ms  float64 `json:"p50ms"`
		P99ms  float64 `json:"p99ms"`
		MaxMs  float64 `json:"maxMs"`
		MBPerS float64 `json:"mbPerSec"`
	} `json:"ops"`
	Server map[string]float64 `json:"server"`
	Extra  map[string]any     `json:"extra"`
}

func main() {
	perOp := flag.Bool("ops", false, "show latencies per operation too")
	base := flag.String("base", "", "label to compare against (default the first)")
	flag.Parse()
	// workload -> metric -> label -> values
	data := map[string]map[string]map[string][]float64{}
	var labels []string
	files, err := filepath.Glob(filepath.Join(flag.Arg(0), "*.json"))
	if err != nil || len(files) == 0 {
		log.Fatalf("no results in %q", flag.Arg(0))
	}
	for _, f := range files {
		parts := strings.Split(strings.TrimSuffix(filepath.Base(f), ".json"), ",")
		if len(parts) != 3 {
			continue
		}
		label, w := parts[0], parts[1]
		if !slices.Contains(labels, label) {
			labels = append(labels, label)
		}
		b, err := os.ReadFile(f)
		if err != nil {
			log.Fatal(err)
		}
		var r result
		if err := json.Unmarshal(b, &r); err != nil {
			log.Fatalf("%s: %v", f, err)
		}
		add := func(metric string, v float64) {
			if data[w] == nil {
				data[w] = map[string]map[string][]float64{}
			}
			if data[w][metric] == nil {
				data[w][metric] = map[string][]float64{}
			}
			data[w][metric][label] = append(data[w][metric][label], v)
		}
		add(" ok/s", r.OKPerSec)
		add(" errors", float64(r.TotalErrors))
		for k, v := range r.Server {
			add("server."+k, v)
		}
		for k, v := range r.Extra {
			if f, ok := v.(float64); ok {
				add("~"+k, f)
			}
		}
		for _, o := range r.Ops {
			if *perOp || len(r.Ops) <= 2 {
				add("op "+o.Op+" p50ms", o.P50ms)
				add("op "+o.Op+" p99ms", o.P99ms)
				add("op "+o.Op+" maxms", o.MaxMs)
			}
		}
	}
	if *base != "" {
		labels = slices.Insert(slices.DeleteFunc(labels, func(l string) bool { return l == *base }), 0, *base)
	}
	for _, w := range slices.Sorted(maps.Keys(data)) {
		fmt.Printf("\n%-44s", w)
		for i, l := range labels {
			fmt.Printf("  %24s", l)
			if i > 0 {
				fmt.Printf(" %16s", "vs "+labels[0])
			}
		}
		fmt.Println()
		for _, m := range slices.Sorted(maps.Keys(data[w])) {
			fmt.Printf("%-44s", strings.TrimLeft(m, " ~"))
			bm, bsd, bn := stats(data[w][m][labels[0]])
			for i, l := range labels {
				mean, sd, n := stats(data[w][m][l])
				fmt.Printf("  %14.3f ±%5.1f%% n%d", mean, pct(sd, mean), n)
				if i > 0 {
					// Welch's t: |t| under about 2.5 at these sizes is noise.
					t := (mean - bm) / math.Sqrt(sd*sd/float64(max(n, 1))+bsd*bsd/float64(max(bn, 1)))
					fmt.Printf(" %+6.1f%% t=%+5.1f", pct(mean-bm, bm), t)
				}
			}
			fmt.Println()
		}
	}
}

func pct(a, b float64) float64 {
	if b == 0 {
		return 0
	}
	return a / b * 100
}

func stats(xs []float64) (mean, sd float64, n int) {
	n = len(xs)
	if n == 0 {
		return
	}
	for _, x := range xs {
		mean += x
	}
	mean /= float64(n)
	if n > 1 {
		for _, x := range xs {
			sd += (x - mean) * (x - mean)
		}
		sd = math.Sqrt(sd / float64(n-1))
	}
	return
}
