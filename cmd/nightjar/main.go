// Command nightjar is an eBPF runtime threat detector for Linux hosts and containers.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Funkevi/nightjar/internal/container"
	"github.com/Funkevi/nightjar/internal/cpumon"
	"github.com/Funkevi/nightjar/internal/event"
	"github.com/Funkevi/nightjar/internal/output"
	"github.com/Funkevi/nightjar/internal/proctree"
	"github.com/Funkevi/nightjar/internal/rules"
	"github.com/Funkevi/nightjar/internal/sensor"
)

var version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "run":
		os.Exit(run(os.Args[2:]))
	case "lint":
		os.Exit(lint(os.Args[2:]))
	case "version", "--version", "-v":
		fmt.Println("nightjar", version)
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `nightjar - eBPF runtime threat detector

usage:
  nightjar run  [flags]   load the eBPF sensor and raise alerts (needs root)
  nightjar lint [-rules path]   compile rules and report problems
  nightjar version

run 'nightjar run -h' for flags`)
}

func loadRules(path string) (*rules.File, []*rules.Rule, error) {
	f, err := rules.Load(path)
	if err != nil {
		return nil, nil, err
	}
	compiled, errs := f.Compile()
	if len(errs) > 0 {
		var sb strings.Builder
		for _, e := range errs {
			sb.WriteString("\n  " + e.Error())
		}
		return nil, nil, fmt.Errorf("%d rule error(s):%s", len(errs), sb.String())
	}
	return f, compiled, nil
}

func lint(args []string) int {
	fs := flag.NewFlagSet("lint", flag.ExitOnError)
	path := fs.String("rules", "rules", "rules file or directory")
	fs.Parse(args)
	f, compiled, err := loadRules(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if _, _, err := f.KernelWatches(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("ok: %s, %d kernel watch entries\n", rules.Summary(compiled), len(f.Watch))
	return 0
}

type stats struct {
	Started      time.Time         `json:"started"`
	Seconds      float64           `json:"seconds"`
	Events       map[string]uint64 `json:"events"`
	EventsTotal  uint64            `json:"events_total"`
	KernelEmit   map[string]uint64 `json:"kernel_emitted"`
	KernelDrops  uint64            `json:"kernel_dropped"`
	Evaluations  uint64            `json:"rule_evaluations"`
	EvalErrors   uint64            `json:"rule_eval_errors"`
	Alerts       map[string]int    `json:"alerts"`
	Suppressed   map[string]int    `json:"suppressed"`
	ProcTable    int               `json:"proc_table"`
	AgentCPUSecs float64           `json:"agent_cpu_seconds"`
	AgentCPUPct  float64           `json:"agent_cpu_percent_of_one_core"`
	AgentRSSMB   float64           `json:"agent_rss_mb"`
	Probes       []string          `json:"probes"`
	Skipped      []string          `json:"probes_skipped,omitempty"`
	ProgIDs      map[string]uint32 `json:"bpf_prog_ids"`
}

func run(args []string) int {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	rulesPath := fs.String("rules", "rules", "rules file or directory")
	alertsPath := fs.String("alerts", "", "append alerts to this file as JSON lines")
	eventsPath := fs.String("events", "", "write every event to this file as JSON lines (debugging; costs CPU)")
	statsPath := fs.String("stats", "", "write run statistics to this JSON file on exit")
	statsEvery := fs.Duration("stats-interval", 0, "log a stats line this often (0 = off)")
	minSev := fs.String("min-severity", "low", "lowest severity to report: info, low, medium, high, critical")
	quiet := fs.Bool("quiet", false, "no console alerts")
	jsonOut := fs.Bool("json", false, "print alerts to stdout as JSON lines instead of text")
	noColor := fs.Bool("no-color", false, "plain console output")
	cpuThreshold := fs.Float64("cpu-threshold", 60, "percent of one core that counts as 'high CPU'")
	cpuInterval := fs.Duration("cpu-interval", 5*time.Second, "CPU sampling interval")
	cpuSamples := fs.Int("cpu-samples", 3, "consecutive high samples before a cpu event")
	dockerSock := fs.String("docker-sock", "/var/run/docker.sock", "Docker API socket for container names")
	duration := fs.Duration("duration", 0, "stop after this long (0 = until interrupted)")
	readyFile := fs.String("ready-file", "", "touch this file once probes are attached")
	logFile := fs.String("log-file", "", "write the agent's own log here instead of stderr")
	fs.Parse(args)

	var logW io.Writer = os.Stderr
	if *logFile != "" {
		lf, err := os.OpenFile(*logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer lf.Close()
		logW = lf
	}
	log := slog.New(slog.NewTextHandler(logW, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if os.Geteuid() != 0 {
		log.Error("nightjar needs root (CAP_BPF, CAP_PERFMON, CAP_SYS_RESOURCE)")
		return 1
	}

	file, compiled, err := loadRules(*rulesPath)
	if err != nil {
		log.Error("rules", "err", err)
		return 1
	}
	kw, watchNames, err := file.KernelWatches()
	if err != nil {
		log.Error("watch list", "err", err)
		return 1
	}
	watches := make([]sensor.Watch, len(kw))
	for i, w := range kw {
		watches[i] = sensor.Watch{Path: w.Path, Suffix: w.Suffix, ID: w.ID, Flags: w.Flags}
	}

	tree := proctree.New(30 * time.Second)
	seeded := tree.Seed()

	sens, err := sensor.New(watches, tree.HostMntNs, proctree.NsInode("/proc/self/ns/pid"), log)
	if err != nil {
		log.Error("sensor", "err", err)
		return 1
	}
	defer sens.Close()

	resolver := container.NewResolver("/sys/fs/cgroup", *dockerSock)
	engine := rules.NewEngine(compiled, tree)
	builder := &rules.Builder{Tree: tree, Containers: resolver.Lookup, Watches: watchNames}

	var jsonl io.Writer
	if *alertsPath != "" {
		f, err := os.OpenFile(*alertsPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			log.Error("alerts file", "err", err)
			return 1
		}
		defer f.Close()
		jsonl = f
	}
	var console io.Writer = os.Stderr
	if *quiet {
		console = nil
	}
	if *jsonOut {
		jsonl, console = io.MultiWriter(nonNil(jsonl, io.Discard), os.Stdout), nil
	}
	color := !*noColor && os.Getenv("NO_COLOR") == "" && output.IsTerminal(os.Stderr)
	if os.Getenv("FORCE_COLOR") != "" {
		color = true
	}
	out := output.New(jsonl, console, color, *minSev)

	var evOut *bufio.Writer
	var evEnc *json.Encoder
	if *eventsPath != "" {
		f, err := os.Create(*eventsPath)
		if err != nil {
			log.Error("events file", "err", err)
			return 1
		}
		defer f.Close()
		evOut = bufio.NewWriterSize(f, 1<<20)
		defer evOut.Flush()
		evEnc = json.NewEncoder(evOut)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if *duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *duration)
		defer cancel()
	}

	events := make(chan *event.Event, 16384)
	go func() {
		if err := sens.Run(ctx, events); err != nil {
			log.Error("ring buffer", "err", err)
		}
	}()
	mon := &cpumon.Monitor{Tree: tree, Interval: *cpuInterval, Threshold: *cpuThreshold,
		Samples: *cpuSamples, Cooldown: 5 * time.Minute, SelfPid: uint32(os.Getpid())}
	go mon.Run(ctx, events)

	log.Info("nightjar started", "version", version, "probes", sens.Describe(), "rules", rules.Summary(compiled),
		"watch_entries", len(watches), "processes_seeded", seeded, "host_mntns", tree.HostMntNs)
	if *readyFile != "" {
		os.WriteFile(*readyFile, []byte(strconv.Itoa(os.Getpid())), 0o644)
	}

	st := stats{Started: time.Now(), Events: map[string]uint64{}, Probes: sens.Attached, Skipped: sens.Skipped,
		ProgIDs: sens.ProgramIDs()}
	counts := map[event.Type]uint64{}
	reap := time.NewTicker(10 * time.Second)
	defer reap.Stop()
	var statTick <-chan time.Time
	if *statsEvery > 0 {
		t := time.NewTicker(*statsEvery)
		defer t.Stop()
		statTick = t.C
	}

loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case ev := <-events:
			counts[ev.Type]++
			if evEnc != nil {
				evEnc.Encode(ev)
			}
			p := tree.Apply(ev)
			if !engine.Interested(ev.Type) {
				continue
			}
			env := builder.Build(ev, p, engine.NeedSiblings(ev.Type))
			for _, a := range engine.Process(env) {
				out.Write(a)
			}
		case <-reap.C:
			tree.Reap(time.Now())
		case <-statTick:
			var total uint64
			for _, v := range counts {
				total += v
			}
			_, drops, _ := sens.KernelStats()
			cpu := selfCPUSeconds()
			log.Info("stats", "events", total, "drops", drops, "alerts", sumInts(engine.Fired),
				"procs", tree.Len(), "agent_cpu_pct", fmt.Sprintf("%.2f", 100*cpu/time.Since(st.Started).Seconds()))
		}
	}

	st.Seconds = time.Since(st.Started).Seconds()
	for t, v := range counts {
		st.Events[t.String()] = v
		st.EventsTotal += v
	}
	st.KernelEmit, st.KernelDrops, _ = sens.KernelStats()
	st.Evaluations, st.EvalErrors = engine.Evaluated, engine.EvalErrors
	st.Alerts, st.Suppressed = engine.Fired, engine.Suppressed
	st.ProcTable = tree.Len()
	st.AgentCPUSecs = selfCPUSeconds()
	st.AgentCPUPct = 100 * st.AgentCPUSecs / st.Seconds
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	st.AgentRSSMB = selfRSSMB()
	if *statsPath != "" {
		b, _ := json.MarshalIndent(st, "", "  ")
		os.WriteFile(*statsPath, b, 0o644)
	}
	keys := make([]string, 0, len(st.Alerts))
	for k := range st.Alerts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	log.Info("nightjar stopped", "seconds", fmt.Sprintf("%.1f", st.Seconds), "events", st.EventsTotal,
		"kernel_drops", st.KernelDrops, "alerts", sumInts(st.Alerts), "agent_cpu_pct", fmt.Sprintf("%.2f", st.AgentCPUPct))
	return 0
}

func nonNil(w, def io.Writer) io.Writer {
	if w == nil {
		return def
	}
	return w
}

func sumInts(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}

// selfCPUSeconds reads utime+stime of this process.
func selfCPUSeconds() float64 {
	b, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return 0
	}
	s := string(b)
	f := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
	if len(f) < 13 {
		return 0
	}
	u, _ := strconv.ParseFloat(f[11], 64)
	k, _ := strconv.ParseFloat(f[12], 64)
	return (u + k) / 100
}

func selfRSSMB() float64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			f := strings.Fields(line)
			kb, _ := strconv.ParseFloat(f[1], 64)
			return kb / 1024
		}
	}
	return 0
}
