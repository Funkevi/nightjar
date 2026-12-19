// Package output writes alerts: JSON lines for machines, a readable block for people.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/Funkevi/nightjar/internal/rules"
)

var sevRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

type Writer struct {
	mu      sync.Mutex
	jsonl   io.Writer
	console io.Writer
	color   bool
	minSev  int
}

func New(jsonl, console io.Writer, color bool, minSev string) *Writer {
	return &Writer{jsonl: jsonl, console: console, color: color, minSev: sevRank[minSev]}
}

const (
	reset = "\033[0m"
	bold  = "\033[1m"
	dim   = "\033[2m"
)

var sevColor = map[string]string{
	"critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[1;33m",
	"low": "\033[36m", "info": "\033[37m",
}

func (w *Writer) c(code, s string) string {
	if !w.color {
		return s
	}
	return code + s + reset
}

func (w *Writer) Write(a *rules.Alert) {
	if sevRank[a.Severity] < w.minSev {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.jsonl != nil {
		b, _ := json.Marshal(a)
		w.jsonl.Write(append(b, '\n'))
	}
	if w.console == nil {
		return
	}
	var sb strings.Builder
	sev := fmt.Sprintf(" %-8s ", strings.ToUpper(a.Severity))
	fmt.Fprintf(&sb, "%s %s %s %s\n", w.c(dim, a.Time.Format("15:04:05.000")), w.c(sevColor[a.Severity], sev),
		w.c(bold, a.RuleID), a.Message)
	where := "host"
	if a.Container != nil {
		where = "container " + a.Container.ID
		if a.Container.Name != "" {
			where += " (" + a.Container.Name
			if a.Container.Image != "" {
				where += ", " + a.Container.Image
			}
			where += ")"
		}
	}
	fmt.Fprintf(&sb, "    %s %s pid=%d uid=%d  %s\n", w.c(dim, "process "), a.Process.Exe, a.Process.Pid, a.Process.UID, w.c(dim, where))
	if a.Process.Ancestry != "" {
		fmt.Fprintf(&sb, "    %s %s\n", w.c(dim, "lineage "), a.Process.Ancestry)
	}
	for i, st := range a.Chain {
		arrow := "├─"
		if i == len(a.Chain)-1 {
			arrow = "└─"
		}
		label := "chain   "
		if i > 0 {
			label = "        "
		}
		fmt.Fprintf(&sb, "    %s %s %s %s(%d) %s\n", w.c(dim, label), arrow, w.c(bold, "["+st.Step+"]"), st.Comm, st.Pid, st.Event)
	}
	if len(a.Mitre) > 0 {
		fmt.Fprintf(&sb, "    %s %s\n", w.c(dim, "att&ck  "), strings.Join(a.Mitre, ", "))
	}
	io.WriteString(w.console, sb.String())
}

// IsTerminal reports whether f is a character device (a TTY).
func IsTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
