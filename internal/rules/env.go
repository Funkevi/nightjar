package rules

import (
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/Funkevi/nightjar/internal/container"
	"github.com/Funkevi/nightjar/internal/event"
	"github.com/Funkevi/nightjar/internal/proctree"
)

// Env is what a rule condition sees. Field names are the `expr` tags, e.g.
// proc.exe, net.port, file.path. Numbers are plain ints so that
// `net.port in [3333, 4444]` compares the way it reads.
type Env struct {
	Type         string       `expr:"type"`
	Proc         ProcEnv      `expr:"proc"`
	Parent       ProcEnv      `expr:"parent"`
	Ancestors    []string     `expr:"ancestors"`     // comm of parent, grandparent, ...
	AncestorExes []string     `expr:"ancestor_exes"` // basename of their executables
	Siblings     []string     `expr:"siblings"`      // comm of the parent's other children
	Container    ContainerEnv `expr:"container"`
	Net          NetEnv       `expr:"net"`
	File         FileEnv      `expr:"file"`
	Ptrace       PtraceEnv    `expr:"ptrace"`
	Dup          DupEnv       `expr:"dup"`
	Sys          SysEnv       `expr:"sys"`
	CPU          CPUEnv       `expr:"cpu"`

	time      time.Time
	ev        *event.Event
	proc      *proctree.Proc
	ancestors []*proctree.Proc
}

type ProcEnv struct {
	Pid         int      `expr:"pid"`
	PPid        int      `expr:"ppid"`
	NsPid       int      `expr:"nspid"`
	Name        string   `expr:"name"` // kernel comm (how it was invoked)
	Exe         string   `expr:"exe"`  // resolved executable path
	ExeName     string   `expr:"exe_name"`
	Cmdline     string   `expr:"cmdline"`
	Args        []string `expr:"args"`
	UID         int      `expr:"uid"`
	EUID        int      `expr:"euid"`
	InContainer bool     `expr:"in_container"`
	Stdin       string   `expr:"stdin"` // none, file, pipe, socket, tty, char ...
	Stdout      string   `expr:"stdout"`
	Stderr      string   `expr:"stderr"`
	StdinPeer   string   `expr:"stdin_peer"` // "ip:port" if stdin is an inet socket
}

type ContainerEnv struct {
	ID      string `expr:"id" json:"id"`
	Name    string `expr:"name" json:"name,omitempty"`
	Image   string `expr:"image" json:"image,omitempty"`
	Runtime string `expr:"runtime" json:"runtime,omitempty"`
	PodUID  string `expr:"pod_uid" json:"pod_uid,omitempty"`
}

type NetEnv struct {
	Family   string `expr:"family"` // inet, inet6, unix
	Addr     string `expr:"addr"`
	Port     int    `expr:"port"`
	SockType string `expr:"sock_type"`
	UnixPath string `expr:"unix_path"`
	Ret      int    `expr:"ret"`
	Success  bool   `expr:"success"` // 0 or EINPROGRESS
	Loopback bool   `expr:"loopback"`
	Private  bool   `expr:"private"`
	Public   bool   `expr:"public"`
}

type FileEnv struct {
	Path         string `expr:"path"`
	Write        bool   `expr:"write"`
	Trunc        bool   `expr:"trunc"`
	Rename       bool   `expr:"rename"`
	CrossNS      bool   `expr:"crossns"`
	ProcMem      bool   `expr:"procmem"`
	ProcMemOther bool   `expr:"procmem_other"` // /proc/<pid>/mem of another process
	Watch        string `expr:"watch"`         // the watch entry that matched
}

type PtraceEnv struct {
	Request    string `expr:"request"`
	TargetPid  int    `expr:"target_pid"`
	TargetName string `expr:"target_name"`
	TargetExe  string `expr:"target_exe"`
}

type DupEnv struct {
	OldFD int    `expr:"oldfd"`
	NewFD int    `expr:"newfd"`
	Inet  bool   `expr:"inet"`
	Peer  string `expr:"peer"`
}

type SysEnv struct {
	Name  string   `expr:"name"`
	Str1  string   `expr:"str1"`
	Str2  string   `expr:"str2"`
	Str3  string   `expr:"str3"`
	Flags []string `expr:"flags"`
	Arg0  int      `expr:"arg0"`
	Arg1  int      `expr:"arg1"`
	Arg2  int      `expr:"arg2"`
}

type CPUEnv struct {
	Percent float64 `expr:"percent"`
	Seconds float64 `expr:"seconds"`
}

// Builder turns an event plus process-table context into an Env.
type Builder struct {
	Tree       *proctree.Tree
	Containers func(cgroupID uint64) *container.Info
	Watches    map[uint32]string
}

// A separate mount namespace alone does not mean "container": systemd units
// (PrivateTmp), snap and plain `unshare -m` give host processes one too. A
// process counts as containerised when its cgroup maps to a known container
// or it runs in a PID namespace other than the host's.
func fillProc(pe *ProcEnv, p *proctree.Proc, hostPid uint32, inContainer bool) {
	if p == nil {
		return
	}
	pe.Pid, pe.PPid, pe.NsPid = int(p.Pid), int(p.PPid), int(p.NsPid)
	pe.Name, pe.Exe, pe.ExeName = p.Comm, p.Exe, p.ExeName()
	pe.Args, pe.Cmdline = p.Args, p.Cmdline()
	pe.UID, pe.EUID = int(p.UID), int(p.EUID)
	pe.InContainer = inContainer || (p.PidNs != 0 && hostPid != 0 && p.PidNs != hostPid)
	pe.Stdin, pe.Stdout, pe.Stderr = p.FD[0].String(), p.FD[1].String(), p.FD[2].String()
	pe.StdinPeer = p.StdinPeer
}

func (b *Builder) Build(ev *event.Event, p *proctree.Proc, needSiblings bool) *Env {
	env := &Env{Type: ev.Type.String(), time: ev.Time, ev: ev, proc: p}
	if c := b.Containers(ev.CgroupID); c != nil {
		env.Container = ContainerEnv{ID: c.ID, Name: c.Name, Image: c.Image, Runtime: c.Runtime, PodUID: c.PodUID}
	}
	hostPid := b.Tree.HostPidNs
	fillProc(&env.Proc, p, hostPid, env.Container.ID != "")
	// The event header is authoritative for credentials/namespaces at this instant.
	env.Proc.UID, env.Proc.EUID = int(ev.UID), int(ev.EUID)
	if ev.PidNs != 0 && ev.PidNs != hostPid {
		env.Proc.InContainer = true
	}

	env.ancestors = b.Tree.Ancestors(p, 16)
	if len(env.ancestors) > 0 {
		fillProc(&env.Parent, env.ancestors[0], hostPid, false)
	}
	env.Ancestors = make([]string, len(env.ancestors))
	env.AncestorExes = make([]string, len(env.ancestors))
	for i, a := range env.ancestors {
		env.Ancestors[i] = a.Comm
		env.AncestorExes[i] = a.ExeName()
	}
	if needSiblings && p != nil {
		for _, s := range b.Tree.Siblings(p) {
			env.Siblings = append(env.Siblings, s.Comm)
		}
	}

	switch {
	case ev.Connect != nil:
		c := ev.Connect
		env.Net = NetEnv{
			Family: c.Family, Port: int(c.Port), SockType: c.SockType, UnixPath: c.UnixPath,
			Ret: int(c.Ret), Success: c.Ret == 0 || c.Ret == -115,
		}
		if c.Addr.IsValid() {
			env.Net.Addr = c.Addr.String()
			env.Net.Loopback = c.Addr.IsLoopback()
			env.Net.Private = c.Addr.IsPrivate() || c.Addr.IsLinkLocalUnicast()
			env.Net.Public = !env.Net.Loopback && !env.Net.Private && !c.Addr.IsUnspecified()
		}
	case ev.Open != nil:
		o := ev.Open
		env.File = FileEnv{
			Path: o.Path, Write: o.Write, Trunc: o.Trunc, Rename: o.Rename,
			CrossNS: o.CrossNS, ProcMem: o.ProcMem, Watch: b.Watches[o.WatchID],
		}
		if o.ProcMem {
			env.File.ProcMemOther = procMemOther(o.Path, ev)
		}
	case ev.Ptrace != nil:
		env.Ptrace = PtraceEnv{Request: ev.Ptrace.Request, TargetPid: int(ev.Ptrace.Target)}
		if t := b.Tree.FindByNsPid(ev.PidNs, ev.Ptrace.Target); t != nil {
			env.Ptrace.TargetName, env.Ptrace.TargetExe = t.Comm, t.Exe
		}
	case ev.Dup != nil:
		env.Dup = DupEnv{OldFD: int(ev.Dup.OldFD), NewFD: int(ev.Dup.NewFD), Inet: ev.Dup.Inet, Peer: ev.Dup.Peer}
	case ev.Sys != nil:
		s := ev.Sys
		env.Sys = SysEnv{Name: s.Name, Str1: s.S1, Str2: s.S2, Str3: s.S3, Flags: s.Flags,
			Arg0: int(s.Args[0]), Arg1: int(s.Args[1]), Arg2: int(s.Args[2])}
	case ev.CPU != nil:
		env.CPU = CPUEnv{Percent: ev.CPU.Percent, Seconds: ev.CPU.Window.Seconds()}
	}
	return env
}

// procMemOther: "/proc/<n>/mem" where n is neither the caller's host pid nor
// its namespace pid.
func procMemOther(p string, ev *event.Event) bool {
	parts := strings.Split(strings.TrimPrefix(p, "/proc/"), "/")
	if len(parts) != 2 {
		return true
	}
	n, err := strconv.ParseUint(parts[0], 10, 32)
	if err != nil {
		return true
	}
	return uint32(n) != ev.Pid && uint32(n) != ev.NsPid && uint32(n) != ev.Tid
}

// Ancestry renders "init(1) > apache2(812) > sh(9001)" for alerts.
func (e *Env) Ancestry() string {
	var parts []string
	for i := len(e.ancestors) - 1; i >= 0; i-- {
		a := e.ancestors[i]
		parts = append(parts, a.Comm+"("+strconv.Itoa(int(a.Pid))+")")
	}
	if e.proc != nil {
		parts = append(parts, e.proc.Comm+"("+strconv.Itoa(int(e.proc.Pid))+")")
	}
	return strings.Join(parts, " > ")
}

// ---- helper functions available inside rule expressions ----

func basename(s string) string { return path.Base(s) }

func prefixed(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func anyPrefixed(items, prefixes []string) bool {
	for _, it := range items {
		if prefixed(it, prefixes) {
			return true
		}
	}
	return false
}

func inCIDR(addr, cidr string) bool {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}
	return p.Contains(a)
}
