// Command conformance sends the same requests to the reference PDS and to
// cocoon and reports every difference a client could observe. See README.md.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/haileyok/cocoon/conformance/internal/wire"
)

type scenario struct {
	name string
	do   func(*Run)
	solo bool // looks at something all scenarios share, so it runs alone
}

// scenarios run in the order they are registered.
var scenarios []scenario

func register(name string, do func(*Run)) {
	scenarios = append(scenarios, scenario{name: name, do: do})
}

func registerSolo(name string, do func(*Run)) {
	scenarios = append(scenarios, scenario{name, do, true})
}

func main() {
	slog.SetDefault(slog.New(slog.DiscardHandler)) // indigo logs every event it checks
	only := flag.String("run", "", "run only scenarios whose name matches this regular expression")
	out := flag.String("out", "", "directory for report.txt and report.json (default: the pair's state directory)")
	allowPath := flag.String("allow", "allow.yaml", "accepted differences")
	expectPath := flag.String("expect", "reference-status.txt", "what the reference answers to each hand-written step")
	update := flag.Bool("update", false, "rewrite the -expect file from this run")
	compare := flag.String("compare", "", "an earlier report.json: say what is new and what is gone since then")
	verbose := flag.Bool("v", false, "print every step")
	workers := flag.Int("workers", 12, "scenarios to run at once")
	list := flag.Bool("list", false, "list scenarios and exit")
	flag.Parse()

	registerAll()
	if *list {
		for _, s := range scenarios {
			fmt.Println(s.name)
		}
		return
	}
	re, err := regexp.Compile(*only)
	if err != nil {
		fatal(err)
	}
	allowed, err := loadAllowed(*allowPath)
	if err != nil {
		fatal(err)
	}
	r, err := connect()
	if err != nil {
		fatal(err)
	}
	if r.env.sides[0].Kind == r.env.sides[1].Kind {
		allowed = nil // a server has no excuse for differing from itself
	}
	r.verbose = *verbose
	if *out == "" {
		*out = filepath.Dir(os.Getenv("CONF_LOGS"))
	}

	start := time.Now()
	runs := make([]*Run, len(scenarios))
	var wg sync.WaitGroup
	slots := make(chan struct{}, *workers)
	for i, s := range scenarios {
		if re.MatchString(s.name) && !s.solo {
			slots <- struct{}{}
			wg.Go(func() {
				runs[i] = r.scenario(i, s)
				<-slots
			})
		}
	}
	wg.Wait()
	for i, s := range scenarios {
		if re.MatchString(s.name) && s.solo {
			runs[i] = r.scenario(i, s)
		}
	}
	rep := &Report{
		Started: start.UTC().Format(time.RFC3339), Seconds: time.Since(start).Seconds(),
		A: r.env.sides[0].Kind, B: r.env.sides[1].Kind, AllScenarios: len(scenarios), Filter: *only,
	}
	skipped := map[string]bool{}
	for _, run := range runs {
		if run == nil {
			continue
		}
		skipped[run.name] = len(run.skipped) > 0
		rep.Scenarios++
		rep.Findings = append(rep.Findings, run.findings...)
		rep.Steps = append(rep.Steps, run.steps...)
		rep.Skipped = append(rep.Skipped, run.skipped...)
		rep.Broken = append(rep.Broken, run.broken...)
	}
	applyAllowed(allowed, rep.Findings)
	kinds := [2]string{rep.A, rep.B}
	if *update {
		if *only != "" {
			fatal(fmt.Errorf("-update needs a run of every scenario"))
		}
		if err := writeExpectations(*expectPath, rep.Steps, kinds); err != nil {
			fatal(err)
		}
	} else if exp, err := loadExpectations(*expectPath); err != nil {
		fatal(err)
	} else {
		rep.Broken = append(rep.Broken, exp.check(rep.Steps, skipped, kinds, *only == "")...)
	}
	if *only == "" {
		for _, a := range allowed {
			if a.hits == 0 {
				rep.Stale = append(rep.Stale, a.ID)
			}
		}
		rep.Routes = compareRoutes()
		rep.Broken = append(rep.Broken, rep.Routes.missed()...)
	}
	if err := rep.write(*out, *compare); err != nil {
		fatal(err)
	}
	os.Exit(rep.exitCode())
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "conformance:", err)
	os.Exit(2)
}

func connect() (*Runner, error) {
	get := func(k string) string {
		v := os.Getenv(k)
		if v == "" {
			fatal(fmt.Errorf("%s is not set: start through run.sh, or eval \"$(pair.sh env)\"", k))
		}
		return v
	}
	state, zone := filepath.Dir(get("CONF_LOGS")), get("CONF_ZONE")
	e := &env{
		plc: get("CONF_PLC"), control: get("CONF_CONTROL"), admin: get("CONF_ADMIN_PASSWORD"), zone: zone,
		keys: map[string]map[string]string{},
		sides: [2]*Side{
			newSide("a", get("CONF_A_KIND"), get("CONF_A"), zone, filepath.Join(state, "a")),
			newSide("b", get("CONF_B_KIND"), get("CONF_B"), zone, filepath.Join(state, "b")),
		},
	}
	home, _ := os.UserHomeDir()
	ref := os.Getenv("CONF_HOME")
	if ref == "" {
		ref = filepath.Join(home, "cocoon-perf", "conformance")
	}
	lex, err := loadLexicons(filepath.Join(ref, "atproto", "lexicons"), filepath.Join(ref, "atproto", "packages", "pds", "lexicons"))
	if err != nil {
		return nil, err
	}
	r := &Runner{env: e, lex: lex, started: time.Now()}
	r.tag = "q" + strconv.FormatInt(time.Now().Unix()%(36*36*36*36), 36)
	for i, s := range e.sides {
		if err := s.openHose(context.Background()); err != nil {
			return nil, err
		}
		host := "fence" + r.tag
		body, _ := json.Marshal(map[string]string{"handle": host + "." + s.Host, "email": host + "@" + s.Host, "password": "fence-password"})
		resp := s.send("POST", "/xrpc/com.atproto.server.createAccount", http.Header{"Content-Type": {"application/json"}}, body, true)
		var acct struct{ Did, AccessJwt string }
		if resp.Err != nil || json.Unmarshal(resp.Raw, &acct) != nil || acct.Did == "" {
			return nil, fmt.Errorf("creating the fence account on %s: %d %s %v", s.Name, resp.Status, resp.Raw, resp.Err)
		}
		r.fences[i] = fenceAccount{acct.Did, acct.AccessJwt}
	}
	return r, nil
}

// scenario runs one scenario. The result is named so that a panic, which
// becomes a harness error, still returns what was collected.
func (r *Runner) scenario(num int, s scenario) (run *Run) {
	run = &Run{Runner: r, name: s.name, num: num, shared: map[string]bool{}, vars: [2]map[string]string{{}, {}}, seen: map[string]int{}, pairs: newPairs()}
	run.ip = r.freshIP()
	for i, side := range r.env.sides {
		run.norm[i] = newNormalizer(side.Host, run.shared, r.env.keyFor)
		run.vars[i]["host"] = side.Host
		run.vars[i]["zone"], run.vars[i]["tag"] = r.env.zone, r.tag
		run.vars[i]["number"] = strconv.FormatInt(r.started.Unix(), 10)
		run.norm[i].tag, run.norm[i].number = r.tag, run.vars[i]["number"]
		run.vars[i]["credentialKey"] = "did:key:" + wire.NewKey().Multikey()
	}
	for i, side := range r.env.sides {
		side.hose.mu.Lock()
		run.hoseAt[i] = len(side.hose.frames)
		side.hose.mu.Unlock()
	}
	defer func() {
		if p := recover(); p != nil {
			run.harnessError("panic", "%v\n%s", p, stack())
		}
	}()
	s.do(run)
	return run
}

func stack() string {
	b := make([]byte, 4096)
	return strings.TrimSpace(string(b[:runtimeStack(b)]))
}
