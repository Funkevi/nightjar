// Command nightjar-console is a desktop front end for Nightjar.
//
// The detector itself is Linux-only (eBPF runs in the Linux kernel). On
// Windows this program drives the real agent inside a WSL2 distro through
// wsl.exe; on Linux it runs the same commands directly. It serves a dashboard
// on 127.0.0.1 and opens it in an app window: start and stop the agent, bring
// the Docker lab up, launch the attack scenarios from eval/scenarios.yaml and
// watch the alerts arrive live, and browse the recorded evaluation results.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

//go:embed ui
var uiFS embed.FS

const pidFile = "/var/tmp/nightjar-console.pid"

type scenario struct {
	ID       string   `yaml:"id" json:"id"`
	Name     string   `yaml:"name" json:"name"`
	Category string   `yaml:"category" json:"category"`
	Mitre    []string `yaml:"mitre" json:"mitre"`
	Run      string   `yaml:"run" json:"run"`
	Expect   []string `yaml:"expect" json:"expect"`
	Settle   float64  `yaml:"settle" json:"settle"`
}

type alertRec struct {
	recv time.Time
	rule string
}

type server struct {
	distro, repo, token string
	lastSeen            time.Time
	seen                bool // the page has connected at least once

	mu       sync.Mutex
	agent    *exec.Cmd
	running  bool
	busy     bool // a scenario (or a run-all) is executing
	alerts   []alertRec
	backlog  []json.RawMessage // recent events, replayed to a newly opened page
	subs     map[chan []byte]struct{}
	scenList []scenario
}

func main() {
	distro := flag.String("distro", "NightjarLab", "WSL distro that holds the lab (Windows only)")
	repo := flag.String("repo", "/root/nightjar", "path of the nightjar checkout inside Linux")
	addr := flag.String("addr", "127.0.0.1:0", "listen address")
	noOpen := flag.Bool("no-open", false, "do not open a window; print the URL")
	flag.Parse()

	tok := make([]byte, 16)
	rand.Read(tok)
	s := &server{distro: *distro, repo: *repo, token: hex.EncodeToString(tok), subs: map[chan []byte]struct{}{},
		lastSeen: time.Now()}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fatal(err)
	}
	url := fmt.Sprintf("http://%s/?t=%s", ln.Addr(), s.token)

	mux := http.NewServeMux()
	ui, _ := fs.Sub(uiFS, "ui")
	mux.Handle("GET /", http.FileServer(http.FS(ui)))
	mux.HandleFunc("GET /api/events", s.auth(s.handleEvents))
	mux.HandleFunc("GET /api/status", s.auth(s.handleStatus))
	mux.HandleFunc("GET /api/scenarios", s.auth(s.handleScenarios))
	mux.HandleFunc("GET /api/results", s.auth(s.handleResults))
	mux.HandleFunc("POST /api/agent/start", s.auth(s.handleAgentStart))
	mux.HandleFunc("POST /api/agent/stop", s.auth(s.handleAgentStop))
	mux.HandleFunc("POST /api/lab/{op}", s.auth(s.handleLab))
	mux.HandleFunc("POST /api/run/{id}", s.auth(s.handleRun))
	mux.HandleFunc("POST /api/heartbeat", s.auth(func(w http.ResponseWriter, r *http.Request) {}))
	mux.HandleFunc("POST /api/quit", s.auth(func(w http.ResponseWriter, r *http.Request) {
		go func() { time.Sleep(200 * time.Millisecond); s.shutdown(0) }()
	}))

	go http.Serve(ln, mux)
	if *noOpen {
		fmt.Println(url)
	} else {
		openWindow(url)
	}
	// Exit (stopping the agent) once the page has been gone for a while:
	// closing the window is how the user quits.
	for range time.Tick(2 * time.Second) {
		s.mu.Lock()
		idle, seen := time.Since(s.lastSeen), s.seen
		s.mu.Unlock()
		if (seen && idle > 20*time.Second) || idle > 90*time.Second {
			s.shutdown(0)
		}
	}
}

func fatal(err error) {
	log.Print(err)
	messageBox("Nightjar Console", err.Error())
	os.Exit(1)
}

func (s *server) shutdown(code int) {
	s.stopAgent()
	os.Exit(code)
}

// auth rejects requests without the session token. The token is in the page
// URL; API calls send it as a header, which a foreign web page cannot do
// without a CORS preflight this server never answers.
func (s *server) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		t := r.Header.Get("X-Token")
		if t == "" && r.URL.Path == "/api/events" {
			t = r.URL.Query().Get("t")
		}
		if t != s.token {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		s.mu.Lock()
		s.lastSeen, s.seen = time.Now(), true
		s.mu.Unlock()
		h(w, r)
	}
}

// ---------------------------------------------------------------- commands

// shell returns a command that runs script with bash as root in the lab:
// through wsl.exe on Windows, directly elsewhere. The script goes in on stdin,
// so no quoting survives two command-line parsers.
func (s *server) shell(ctx context.Context, script string) *exec.Cmd {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "wsl.exe", "-d", s.distro, "-u", "root", "--", "bash", "-s")
	} else {
		cmd = exec.CommandContext(ctx, "bash", "-s")
	}
	hideWindow(cmd)
	cmd.Stdin = strings.NewReader("cd " + shq(s.repo) + " || exit 97\n" + script + "\n")
	return cmd
}

// output runs a short script and returns its combined output.
func (s *server) output(timeout time.Duration, script string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	b, err := s.shell(ctx, script).CombinedOutput()
	return strings.ReplaceAll(string(b), "\x00", ""), err
}

func shq(v string) string { return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'" }

// ------------------------------------------------------------------ events

func (s *server) publish(v any) {
	b, _ := json.Marshal(v)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.backlog = append(s.backlog, b)
	if len(s.backlog) > 600 {
		s.backlog = s.backlog[len(s.backlog)-500:]
	}
	for c := range s.subs {
		select {
		case c <- b:
		default: // slow page: drop rather than block the agent reader
		}
	}
}

func (s *server) handleEvents(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", 500)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	c := make(chan []byte, 256)
	s.mu.Lock()
	old := append([]json.RawMessage(nil), s.backlog...)
	s.subs[c] = struct{}{}
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.subs, c); s.mu.Unlock() }()
	for _, b := range old {
		fmt.Fprintf(w, "data: %s\n\n", b)
	}
	fl.Flush()
	ping := time.NewTicker(10 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case b := <-c:
			fmt.Fprintf(w, "data: %s\n\n", b)
			fl.Flush()
		case <-ping.C:
			s.mu.Lock()
			s.lastSeen = time.Now() // an open stream means the window is open
			s.mu.Unlock()
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		}
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// ------------------------------------------------------------------ status

func (s *server) handleStatus(w http.ResponseWriter, r *http.Request) {
	out, err := s.output(30*time.Second, `
echo repo=1
[ -x bin/nightjar ] && echo built=1 || echo built=0
command -v docker >/dev/null && docker info >/dev/null 2>&1 && echo docker=1 || echo docker=0
[ "$(docker inspect -f '{{.State.Running}}' nj-web 2>/dev/null)" = true ] && echo lab=1 || echo lab=0
echo "kernel=$(uname -r)"
echo "version=$(./bin/nightjar version 2>/dev/null | head -1)"
echo "rules=$(./bin/nightjar lint -rules rules 2>/dev/null | head -1)"`)
	st := map[string]any{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			st[k] = v
		}
	}
	st["platform"], st["distro"], st["repo"] = runtime.GOOS, s.distro, s.repo
	st["repo_ok"] = strings.Contains(out, "repo=1")
	if err != nil && !strings.Contains(out, "repo=1") {
		st["error"] = strings.TrimSpace(out + " " + err.Error())
		if runtime.GOOS == "windows" {
			st["error"] = fmt.Sprintf("Could not reach %s inside the WSL distro %q. %s", s.repo, s.distro,
				strings.TrimSpace(out))
		}
	}
	s.mu.Lock()
	st["agent"] = s.running
	st["busy"] = s.busy
	s.mu.Unlock()
	writeJSON(w, st)
}

// ------------------------------------------------------------------- agent

var statsRe = regexp.MustCompile(`(\w+)=("[^"]*"|\S+)`)

func (s *server) handleAgentStart(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		writeJSON(w, map[string]any{"ok": true})
		return
	}
	s.mu.Unlock()
	// Only a previous console's own agent is ever stopped here (pid file).
	script := `
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
if [ -s ` + pidFile + ` ] && kill -0 "$(cat ` + pidFile + `)" 2>/dev/null; then
  kill -INT "$(cat ` + pidFile + `)"; sleep 1
fi
echo $$ > ` + pidFile + `
exec ./bin/nightjar run -rules rules -json -stats-interval 2s`
	cmd := s.shell(context.Background(), script)
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.mu.Lock()
	s.agent, s.running = cmd, true
	s.mu.Unlock()
	s.publish(map[string]any{"type": "agent", "running": true})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // alerts, one JSON object per line
		defer wg.Done()
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			line := sc.Bytes()
			var a struct {
				Rule string `json:"rule_id"`
			}
			if json.Unmarshal(line, &a) != nil || a.Rule == "" {
				s.publish(map[string]any{"type": "log", "line": string(line)})
				continue
			}
			s.mu.Lock()
			s.alerts = append(s.alerts, alertRec{time.Now(), a.Rule})
			if len(s.alerts) > 5000 {
				s.alerts = s.alerts[len(s.alerts)-4000:]
			}
			s.mu.Unlock()
			s.publish(map[string]any{"type": "alert", "alert": json.RawMessage(append([]byte(nil), line...))})
		}
	}()
	go func() { // the agent's own log: startup line, periodic stats, errors
		defer wg.Done()
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			line := sc.Text()
			if strings.Contains(line, "msg=stats") {
				kv := map[string]string{}
				for _, m := range statsRe.FindAllStringSubmatch(line, -1) {
					kv[m[1]] = strings.Trim(m[2], `"`)
				}
				s.publish(map[string]any{"type": "stats", "stats": kv})
				continue
			}
			s.publish(map[string]any{"type": "log", "line": line})
		}
	}()
	go func() {
		wg.Wait()
		err := cmd.Wait()
		s.mu.Lock()
		s.running, s.agent = false, nil
		s.mu.Unlock()
		msg := "agent stopped"
		if err != nil {
			msg += ": " + err.Error()
		}
		s.publish(map[string]any{"type": "agent", "running": false, "msg": msg})
	}()
	writeJSON(w, map[string]any{"ok": true})
}

func (s *server) stopAgent() {
	s.mu.Lock()
	cmd := s.agent
	s.mu.Unlock()
	if cmd == nil {
		return
	}
	// SIGINT inside Linux, so the agent detaches its probes and prints its
	// summary; killing wsl.exe alone would not reach it.
	s.output(15*time.Second, `[ -s `+pidFile+` ] && kill -INT "$(cat `+pidFile+`)" 2>/dev/null; rm -f `+pidFile)
	done := make(chan struct{})
	go func() {
		for {
			s.mu.Lock()
			r := s.running
			s.mu.Unlock()
			if !r {
				close(done)
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		cmd.Process.Kill()
	}
}

func (s *server) handleAgentStop(w http.ResponseWriter, r *http.Request) {
	s.stopAgent()
	writeJSON(w, map[string]any{"ok": true})
}

// --------------------------------------------------------------------- lab

func (s *server) handleLab(w http.ResponseWriter, r *http.Request) {
	var script string
	switch r.PathValue("op") {
	case "up":
		script = `docker compose -f lab/docker-compose.yml up -d --wait 2>&1 | tail -15
for i in $(seq 1 100); do docker exec nj-victim nc -z -w 1 listener 8000 2>/dev/null && break; sleep 0.3; done
echo "lab ready"`
	case "down":
		script = `docker compose -f lab/docker-compose.yml down 2>&1 | tail -15`
	case "build":
		script = `export GOFLAGS=-buildvcs=false PATH=$PATH:/usr/local/go/bin; make build 2>&1 | tail -15`
	default:
		http.NotFound(w, r)
		return
	}
	s.publish(map[string]any{"type": "log", "line": "$ lab " + r.PathValue("op")})
	go func() {
		out, err := s.output(10*time.Minute, script)
		for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
			if l != "" {
				s.publish(map[string]any{"type": "log", "line": l})
			}
		}
		s.publish(map[string]any{"type": "lab", "op": r.PathValue("op"), "ok": err == nil})
	}()
	writeJSON(w, map[string]any{"ok": true})
}

// --------------------------------------------------------------- scenarios

func (s *server) scenarios() ([]scenario, error) {
	s.mu.Lock()
	if s.scenList != nil {
		defer s.mu.Unlock()
		return s.scenList, nil
	}
	s.mu.Unlock()
	out, err := s.output(30*time.Second, "cat eval/scenarios.yaml")
	if err != nil {
		return nil, fmt.Errorf("reading eval/scenarios.yaml: %v: %s", err, out)
	}
	var f struct {
		Scenarios []scenario `yaml:"scenarios"`
	}
	if err := yaml.Unmarshal([]byte(out), &f); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.scenList = f.Scenarios
	s.mu.Unlock()
	return f.Scenarios, nil
}

func (s *server) handleScenarios(w http.ResponseWriter, r *http.Request) {
	sc, err := s.scenarios()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, sc)
}

// handleRun runs one scenario, or "all" of them in order. A scenario counts
// as detected when one of its expected rules fires between its start and a
// few seconds after its command returns (the same rule as eval/run_eval.py).
func (s *server) handleRun(w http.ResponseWriter, r *http.Request) {
	all, err := s.scenarios()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	id := r.PathValue("id")
	var todo []scenario
	for _, c := range all {
		if id == "all" || c.ID == id {
			todo = append(todo, c)
		}
	}
	if len(todo) == 0 {
		http.NotFound(w, r)
		return
	}
	s.mu.Lock()
	if s.busy || !s.running {
		running := s.running
		s.mu.Unlock()
		msg := "a scenario is already running"
		if !running {
			msg = "start the agent first"
		}
		http.Error(w, msg, http.StatusConflict)
		return
	}
	s.busy = true
	s.mu.Unlock()
	go func() {
		defer func() {
			s.mu.Lock()
			s.busy = false
			s.mu.Unlock()
			s.publish(map[string]any{"type": "idle"})
		}()
		for _, c := range todo {
			s.runOne(c)
		}
	}()
	writeJSON(w, map[string]any{"ok": true, "count": len(todo)})
}

func (s *server) runOne(c scenario) {
	s.publish(map[string]any{"type": "scenario", "id": c.ID, "state": "running", "cmd": c.Run})
	t0 := time.Now().Add(-200 * time.Millisecond)
	out, err := s.output(2*time.Minute, c.Run)
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		code = -1
	}
	settle := c.Settle
	if settle == 0 {
		settle = 2.5
	}
	time.Sleep(time.Duration(settle * float64(time.Second)))
	t1 := time.Now()

	fired := map[string]bool{}
	s.mu.Lock()
	for _, a := range s.alerts {
		if !a.recv.Before(t0) && !a.recv.After(t1) {
			fired[a.rule] = true
		}
	}
	s.mu.Unlock()
	var list []string
	detected := false
	for k := range fired {
		list = append(list, k)
	}
	for _, e := range c.Expect {
		if fired[e] {
			detected = true
		}
	}
	tail := strings.TrimSpace(out)
	if len(tail) > 300 {
		tail = tail[len(tail)-300:]
	}
	s.publish(map[string]any{"type": "scenario", "id": c.ID, "state": "done", "exit": code,
		"detected": detected, "fired": list, "output": tail})
}

// ----------------------------------------------------------------- results

// handleResults returns the summaries of the recorded evaluation runs in
// eval/results (the numbers the README reports).
func (s *server) handleResults(w http.ResponseWriter, r *http.Request) {
	res := map[string]any{}
	for _, name := range []string{"scenarios", "atomic", "benign", "overhead", "rules-v1/atomic",
		"overhead-before-batching/overhead"} {
		out, err := s.output(30*time.Second, "cat eval/results/"+name+".json")
		if err != nil {
			continue
		}
		var v map[string]any
		if json.Unmarshal([]byte(out), &v) != nil {
			continue
		}
		delete(v, "raw")
		delete(v, "agent_runs")
		if cases, ok := v["cases"].([]any); ok && name != "scenarios" {
			v["cases"] = len(cases) // the per-test list is in atomic.md
		}
		if _, ok := v["skipped"].([]any); ok {
			delete(v, "skipped")
		}
		res[name] = v
	}
	writeJSON(w, res)
}
