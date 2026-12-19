// Package proctree keeps a live process table built from fork/exec/exit
// events (seeded from /proc at start-up), so rules can reason about lineage:
// "is any ancestor a web server?", "is B a descendant of A?".
//
// Exited processes are kept while they still have live descendants (or for a
// grace period), so a reverse shell whose parent already exited still shows
// the web server it came from.
package proctree

import (
	"bufio"
	"bytes"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Funkevi/nightjar/internal/event"
)

type Proc struct {
	Pid, PPid    uint32
	NsPid        uint32
	Comm         string
	Exe          string
	Args         []string
	UID, EUID    uint32
	MntNs, PidNs uint32
	CgroupID     uint64
	FD           [3]event.FDKind
	StdinPeer    string
	Start        time.Time
	ExecTime     time.Time
	Exited       bool
	ExitTime     time.Time
	children     map[uint32]struct{}
}

// ExeName is the basename of the executable (or of comm if unknown).
func (p *Proc) ExeName() string {
	if p.Exe == "" {
		return p.Comm
	}
	return path.Base(p.Exe)
}

func (p *Proc) Cmdline() string { return strings.Join(p.Args, " ") }

type Tree struct {
	mu        sync.RWMutex
	procs     map[uint32]*Proc
	keep      time.Duration
	HostMntNs uint32
	HostPidNs uint32
}

func New(keep time.Duration) *Tree {
	t := &Tree{procs: make(map[uint32]*Proc, 1024), keep: keep}
	t.HostMntNs = NsInode("/proc/1/ns/mnt")
	t.HostPidNs = NsInode("/proc/1/ns/pid")
	return t
}

// Seed loads every running process from /proc.
func (t *Tree) Seed() int {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	for _, e := range ents {
		pid, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		if p := readProc(uint32(pid)); p != nil {
			p.Start = now
			t.procs[p.Pid] = p
		}
	}
	for _, p := range t.procs {
		if parent := t.procs[p.PPid]; parent != nil && p.Pid != p.PPid {
			parent.addChild(p.Pid)
		}
	}
	return len(t.procs)
}

func (p *Proc) addChild(c uint32) {
	if p.children == nil {
		p.children = make(map[uint32]struct{})
	}
	p.children[c] = struct{}{}
}

// Apply folds one event into the table and returns the process it belongs to.
// The returned pointer is only safe to read from the goroutine calling Apply.
func (t *Tree) Apply(ev *event.Event) *Proc {
	t.mu.Lock()
	defer t.mu.Unlock()

	switch ev.Type {
	case event.Fork:
		parent := t.getOrCreate(ev)
		child := &Proc{
			Pid: ev.Fork.Child, PPid: parent.Pid, Comm: parent.Comm, Exe: parent.Exe,
			Args: parent.Args, UID: ev.UID, EUID: ev.EUID, MntNs: ev.MntNs, PidNs: ev.PidNs,
			CgroupID: ev.CgroupID, FD: parent.FD, StdinPeer: parent.StdinPeer, Start: ev.Time,
		}
		if old := t.procs[child.Pid]; old != nil { // pid reuse
			t.detach(old)
		}
		t.procs[child.Pid] = child
		parent.addChild(child.Pid)
		return parent

	case event.Exec:
		p := t.getOrCreate(ev)
		if p.PPid != ev.PPid && ev.PPid != 0 {
			t.reparent(p, ev.PPid)
		}
		x := ev.Exec
		p.Comm = ev.Comm
		if x.Exe != "" {
			p.Exe = x.Exe
		} else {
			p.Exe = x.Filename
		}
		p.Args = x.Args
		p.UID, p.EUID = ev.UID, ev.EUID
		p.MntNs, p.PidNs, p.NsPid = ev.MntNs, ev.PidNs, ev.NsPid
		p.CgroupID = ev.CgroupID
		p.FD = x.FD
		p.StdinPeer = x.StdinPeer
		p.ExecTime = ev.Time
		return p

	case event.Exit:
		p := t.getOrCreate(ev)
		p.Exited = true
		p.ExitTime = ev.Time
		return p
	}

	p := t.getOrCreate(ev)
	// Credentials and namespaces can change after exec (setuid, setns, unshare).
	p.UID, p.EUID = ev.UID, ev.EUID
	p.MntNs, p.PidNs = ev.MntNs, ev.PidNs
	if p.NsPid == 0 {
		p.NsPid = ev.NsPid
	}
	p.CgroupID = ev.CgroupID
	return p
}

func (t *Tree) getOrCreate(ev *event.Event) *Proc {
	if p := t.procs[ev.Pid]; p != nil {
		if p.Exited && ev.Type != event.Exit { // stale entry, pid reused without a fork seen
			t.detach(p)
		} else {
			return p
		}
	}
	p := readProc(ev.Pid)
	if p == nil {
		p = &Proc{Pid: ev.Pid, Comm: ev.Comm}
	}
	p.PPid = ev.PPid
	p.UID, p.EUID = ev.UID, ev.EUID
	p.MntNs, p.PidNs, p.NsPid = ev.MntNs, ev.PidNs, ev.NsPid
	p.CgroupID = ev.CgroupID
	p.Start = ev.Time
	t.procs[p.Pid] = p
	if parent := t.procs[p.PPid]; parent != nil {
		parent.addChild(p.Pid)
	}
	return p
}

func (t *Tree) reparent(p *Proc, ppid uint32) {
	if old := t.procs[p.PPid]; old != nil {
		delete(old.children, p.Pid)
	}
	p.PPid = ppid
	if np := t.procs[ppid]; np != nil {
		np.addChild(p.Pid)
	}
}

func (t *Tree) detach(p *Proc) {
	if parent := t.procs[p.PPid]; parent != nil {
		delete(parent.children, p.Pid)
	}
	delete(t.procs, p.Pid)
}

// Get returns the process, or nil. Caller must be the Apply goroutine.
func (t *Tree) Get(pid uint32) *Proc {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.procs[pid]
}

// Ancestors returns parent, grandparent, ... up to max entries.
func (t *Tree) Ancestors(p *Proc, max int) []*Proc {
	t.mu.RLock()
	defer t.mu.RUnlock()
	var out []*Proc
	cur := p
	for i := 0; i < max && cur != nil; i++ {
		if cur.PPid == 0 || cur.PPid == cur.Pid {
			break
		}
		parent := t.procs[cur.PPid]
		if parent == nil {
			break
		}
		out = append(out, parent)
		cur = parent
	}
	return out
}

// Siblings returns the other children of p's parent.
func (t *Tree) Siblings(p *Proc) []*Proc {
	t.mu.RLock()
	defer t.mu.RUnlock()
	parent := t.procs[p.PPid]
	if parent == nil {
		return nil
	}
	var out []*Proc
	for c := range parent.children {
		if c == p.Pid {
			continue
		}
		if s := t.procs[c]; s != nil {
			out = append(out, s)
		}
	}
	return out
}

// IsSelfOrDescendant reports whether pid is anc or one of its descendants.
func (t *Tree) IsSelfOrDescendant(pid, anc uint32) bool {
	if pid == anc {
		return true
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	cur := t.procs[pid]
	for i := 0; i < 32 && cur != nil; i++ {
		if cur.PPid == anc {
			return true
		}
		if cur.PPid == 0 || cur.PPid == cur.Pid {
			return false
		}
		cur = t.procs[cur.PPid]
	}
	return false
}

// Related: same process, either is an ancestor of the other, or siblings
// (pipeline members such as "cat f | sh | nc host port").
func (t *Tree) Related(a, b uint32) bool {
	if t.IsSelfOrDescendant(a, b) || t.IsSelfOrDescendant(b, a) {
		return true
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	pa, pb := t.procs[a], t.procs[b]
	return pa != nil && pb != nil && pa.PPid == pb.PPid && pa.PPid != 0
}

// FindByNsPid finds a process from its pid inside a pid namespace (ptrace
// targets from a container are given in the container's numbering).
func (t *Tree) FindByNsPid(pidns, nspid uint32) *Proc {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if pidns == t.HostPidNs {
		return t.procs[nspid]
	}
	for _, p := range t.procs {
		if p.PidNs == pidns && p.NsPid == nspid && !p.Exited {
			return p
		}
	}
	return nil
}

// Snapshot copies a process under the read lock, for other goroutines.
func (t *Tree) Snapshot(pid uint32) (Proc, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	p := t.procs[pid]
	if p == nil {
		return Proc{}, false
	}
	c := *p
	c.children = nil
	return c, true
}

// LiveSnapshot is what the CPU monitor needs, copied under the lock.
type LiveSnapshot struct {
	Pid, PPid uint32
	Comm      string
	Start     time.Time
}

func (t *Tree) Live() []LiveSnapshot {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]LiveSnapshot, 0, len(t.procs))
	for _, p := range t.procs {
		if !p.Exited && p.PPid != 2 && p.Pid != 2 {
			out = append(out, LiveSnapshot{p.Pid, p.PPid, p.Comm, p.Start})
		}
	}
	return out
}

// Reap drops exited processes older than the grace period that have no
// remaining children. Returns the table size.
func (t *Tree) Reap(now time.Time) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	for changed := true; changed; {
		changed = false
		for pid, p := range t.procs {
			if p.Exited && now.Sub(p.ExitTime) > t.keep && len(p.children) == 0 {
				if parent := t.procs[p.PPid]; parent != nil {
					delete(parent.children, pid)
				}
				delete(t.procs, pid)
				changed = true
			}
		}
	}
	return len(t.procs)
}

func (t *Tree) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.procs)
}

// ---- /proc readers ----

func readProc(pid uint32) *Proc {
	dir := "/proc/" + strconv.FormatUint(uint64(pid), 10)
	stat, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return nil
	}
	p := &Proc{Pid: pid}
	// pid (comm) state ppid ...
	lp, rp := bytes.IndexByte(stat, '('), bytes.LastIndexByte(stat, ')')
	if lp < 0 || rp < lp {
		return nil
	}
	p.Comm = string(stat[lp+1 : rp])
	fields := strings.Fields(string(stat[rp+1:]))
	if len(fields) > 1 {
		v, _ := strconv.ParseUint(fields[1], 10, 32)
		p.PPid = uint32(v)
	}
	if exe, err := os.Readlink(dir + "/exe"); err == nil {
		p.Exe = exe
	}
	if cl, err := os.ReadFile(dir + "/cmdline"); err == nil {
		p.Args = SplitArgs(cl)
	}
	if f, err := os.Open(dir + "/status"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := sc.Text()
			switch {
			case strings.HasPrefix(line, "Uid:"):
				f := strings.Fields(line)
				if len(f) >= 3 {
					u, _ := strconv.ParseUint(f[1], 10, 32)
					e, _ := strconv.ParseUint(f[2], 10, 32)
					p.UID, p.EUID = uint32(u), uint32(e)
				}
			case strings.HasPrefix(line, "NSpid:"):
				f := strings.Fields(line)
				v, _ := strconv.ParseUint(f[len(f)-1], 10, 32)
				p.NsPid = uint32(v)
			}
		}
		f.Close()
	}
	p.MntNs = NsInode(dir + "/ns/mnt")
	p.PidNs = NsInode(dir + "/ns/pid")
	if cg, err := os.ReadFile(dir + "/cgroup"); err == nil {
		for _, line := range strings.Split(string(cg), "\n") {
			if strings.HasPrefix(line, "0::") {
				var st syscall.Stat_t
				if syscall.Stat(filepath.Join("/sys/fs/cgroup", line[3:]), &st) == nil {
					p.CgroupID = st.Ino
				}
			}
		}
	}
	return p
}

// SplitArgs splits a NUL-separated argv block.
func SplitArgs(b []byte) []string {
	b = bytes.TrimRight(b, "\x00")
	if len(b) == 0 {
		return nil
	}
	parts := bytes.Split(b, []byte{0})
	out := make([]string, len(parts))
	for i, p := range parts {
		out[i] = string(p)
	}
	return out
}

// NsInode returns the inode of a namespace link such as /proc/self/ns/pid.
func NsInode(link string) uint32 {
	s, err := os.Readlink(link) // "mnt:[4026531841]"
	if err != nil {
		return 0
	}
	i, j := strings.IndexByte(s, '['), strings.IndexByte(s, ']')
	if i < 0 || j < i {
		return 0
	}
	v, _ := strconv.ParseUint(s[i+1:j], 10, 32)
	return uint32(v)
}
