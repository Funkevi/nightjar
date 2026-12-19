// Package cpumon samples per-process CPU use from /proc and emits a synthetic
// "cpu" event when a process stays above a threshold for several samples in a
// row. Rules chain it with kernel events (dropped binary -> pool connection ->
// pegged CPU) to spot crypto-miners by behaviour rather than by name.
package cpumon

import (
	"bytes"
	"context"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Funkevi/nightjar/internal/event"
	"github.com/Funkevi/nightjar/internal/proctree"
)

const clkTck = 100 // USER_HZ on every mainstream Linux build

type Monitor struct {
	Tree      *proctree.Tree
	Interval  time.Duration
	Threshold float64 // percent of one core
	Samples   int     // consecutive samples above threshold before reporting
	Cooldown  time.Duration
	SelfPid   uint32

	state map[uint32]*procState
}

type procState struct {
	ticks    uint64
	streak   int
	sum      float64
	reported time.Time
}

func (m *Monitor) Run(ctx context.Context, out chan<- *event.Event) {
	m.state = map[uint32]*procState{}
	t := time.NewTicker(m.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			m.sample(now, out, ctx)
		}
	}
}

func (m *Monitor) sample(now time.Time, out chan<- *event.Event, ctx context.Context) {
	seen := map[uint32]bool{}
	for _, p := range m.Tree.Live() {
		if p.Pid == m.SelfPid {
			continue
		}
		ticks, ok := readTicks(p.Pid)
		if !ok {
			continue
		}
		seen[p.Pid] = true
		st := m.state[p.Pid]
		if st == nil {
			m.state[p.Pid] = &procState{ticks: ticks}
			continue
		}
		delta := float64(ticks - st.ticks)
		st.ticks = ticks
		pct := delta / clkTck / m.Interval.Seconds() * 100
		if pct >= m.Threshold {
			st.streak++
			st.sum += pct
		} else {
			st.streak, st.sum = 0, 0
		}
		if st.streak >= m.Samples && now.Sub(st.reported) > m.Cooldown {
			st.reported = now
			ev := &event.Event{
				Type: event.CPU, Time: now, Pid: p.Pid, Tid: p.Pid, PPid: p.PPid, Comm: p.Comm,
				CPU: &event.CPUData{Percent: st.sum / float64(st.streak), Window: time.Duration(st.streak) * m.Interval},
			}
			if full, ok := m.Tree.Snapshot(p.Pid); ok {
				ev.UID, ev.EUID, ev.MntNs, ev.PidNs, ev.CgroupID = full.UID, full.EUID, full.MntNs, full.PidNs, full.CgroupID
			}
			select {
			case out <- ev:
			case <-ctx.Done():
				return
			}
		}
	}
	for pid := range m.state {
		if !seen[pid] {
			delete(m.state, pid)
		}
	}
}

// readTicks returns utime+stime from /proc/<pid>/stat.
func readTicks(pid uint32) (uint64, bool) {
	b, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/stat")
	if err != nil {
		return 0, false
	}
	rp := bytes.LastIndexByte(b, ')')
	if rp < 0 {
		return 0, false
	}
	f := strings.Fields(string(b[rp+1:]))
	// after ")": state(0) ppid(1) ... utime(11) stime(12)
	if len(f) < 13 {
		return 0, false
	}
	u, _ := strconv.ParseUint(f[11], 10, 64)
	s, _ := strconv.ParseUint(f[12], 10, 64)
	return u + s, true
}
