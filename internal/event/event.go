// Package event is the agent's in-memory form of what the kernel sensor reports.
package event

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Type is the kind of event. Values 1-8 match enum event_type in bpf/nightjar.h;
// CPU is synthesised in user space by the CPU monitor.
type Type uint8

const (
	Exec    Type = 1
	Fork    Type = 2
	Exit    Type = 3
	Connect Type = 4
	Open    Type = 5
	Ptrace  Type = 6
	Dup     Type = 7
	Syscall Type = 8
	CPU     Type = 100
)

var typeNames = map[Type]string{
	Exec: "exec", Fork: "fork", Exit: "exit", Connect: "connect", Open: "open",
	Ptrace: "ptrace", Dup: "dup", Syscall: "syscall", CPU: "cpu",
}

func (t Type) String() string {
	if s, ok := typeNames[t]; ok {
		return s
	}
	return fmt.Sprintf("type%d", t)
}

// TypeByName maps a rule-file type name back to a Type.
func TypeByName(s string) (Type, bool) {
	for t, n := range typeNames {
		if n == s {
			return t, true
		}
	}
	return 0, false
}

// FDKind matches enum fd_kind in bpf/nightjar.h.
type FDKind uint8

func (k FDKind) String() string {
	switch k {
	case 1:
		return "file"
	case 2:
		return "pipe"
	case 3:
		return "socket"
	case 4:
		return "tty"
	case 5:
		return "char"
	case 6:
		return "dir"
	case 7:
		return "other"
	}
	return "none"
}

// Event is one decoded kernel (or synthetic) event. Exactly one of the
// payload pointers is set, matching Type.
type Event struct {
	Type     Type      `json:"type"`
	Time     time.Time `json:"time"`
	Pid      uint32    `json:"pid"`
	Tid      uint32    `json:"tid"`
	PPid     uint32    `json:"ppid"`
	UID      uint32    `json:"uid"`
	GID      uint32    `json:"gid"`
	EUID     uint32    `json:"euid"`
	MntNs    uint32    `json:"mntns"`
	PidNs    uint32    `json:"pidns"`
	NsPid    uint32    `json:"nspid"`
	CgroupID uint64    `json:"cgroup_id"`
	Comm     string    `json:"comm"`

	Exec    *ExecData    `json:"exec,omitempty"`
	Fork    *ForkData    `json:"fork,omitempty"`
	Exit    *ExitData    `json:"exit,omitempty"`
	Connect *ConnectData `json:"connect,omitempty"`
	Open    *OpenData    `json:"open,omitempty"`
	Ptrace  *PtraceData  `json:"ptrace,omitempty"`
	Dup     *DupData     `json:"dup,omitempty"`
	Sys     *SysData     `json:"sys,omitempty"`
	CPU     *CPUData     `json:"cpu,omitempty"`
}

type ExecData struct {
	Filename      string    `json:"filename"`
	Exe           string    `json:"exe"`
	Args          []string  `json:"args"`
	ArgsTruncated bool      `json:"args_truncated,omitempty"`
	FD            [3]FDKind `json:"-"`
	StdinPeer     string    `json:"stdin_peer,omitempty"` // "ip:port" when stdin is an inet socket
}

type ForkData struct {
	Child uint32 `json:"child"`
}

type ExitData struct {
	Code uint32 `json:"code"`
}

type ConnectData struct {
	FD       int32      `json:"fd"`
	Ret      int32      `json:"ret"`
	Family   string     `json:"family"` // inet, inet6, unix
	Addr     netip.Addr `json:"addr"`
	Port     uint16     `json:"port"`
	SockType string     `json:"sock_type"` // stream, dgram, raw, ...
	UnixPath string     `json:"unix_path,omitempty"`
}

type OpenData struct {
	Path      string `json:"path"`
	FFlags    uint32 `json:"f_flags"`
	Write     bool   `json:"write"`
	Trunc     bool   `json:"trunc"`
	Rename    bool   `json:"rename,omitempty"`
	Watched   bool   `json:"watched"`
	WatchID   uint32 `json:"watch_id,omitempty"`
	CrossNS   bool   `json:"cross_ns,omitempty"`
	ProcMem   bool   `json:"proc_mem,omitempty"`
	FileMntNs uint32 `json:"file_mntns,omitempty"`
}

type PtraceData struct {
	Request string `json:"request"`
	Target  uint32 `json:"target"`
	Addr    uint64 `json:"addr"`
}

type DupData struct {
	OldFD int32  `json:"oldfd"`
	NewFD int32  `json:"newfd"`
	Inet  bool   `json:"inet"`
	Peer  string `json:"peer,omitempty"`
}

type SysData struct {
	Name  string    `json:"name"`
	Args  [3]uint64 `json:"args"`
	S1    string    `json:"s1,omitempty"`
	S2    string    `json:"s2,omitempty"`
	S3    string    `json:"s3,omitempty"`
	Flags []string  `json:"flags,omitempty"` // decoded CLONE_NEW* for setns/unshare
}

type CPUData struct {
	Percent float64       `json:"percent"`
	Window  time.Duration `json:"window"`
}

// Summary is a one-line human description, used in alert chains.
func (e *Event) Summary() string {
	switch {
	case e.Exec != nil:
		s := "exec " + e.Exec.Exe
		if len(e.Exec.Args) > 1 {
			s += " " + strings.Join(e.Exec.Args[1:], " ")
		}
		if e.Exec.StdinPeer != "" {
			s += " (stdin=" + e.Exec.StdinPeer + ")"
		}
		return clip(s, 200)
	case e.Fork != nil:
		return fmt.Sprintf("fork -> %d", e.Fork.Child)
	case e.Exit != nil:
		return fmt.Sprintf("exit code=%d", e.Exit.Code)
	case e.Connect != nil:
		c := e.Connect
		if c.Family == "unix" {
			return fmt.Sprintf("connect unix:%s ret=%d", c.UnixPath, c.Ret)
		}
		return fmt.Sprintf("connect %s %s ret=%d", c.SockType, netip.AddrPortFrom(c.Addr, c.Port), c.Ret)
	case e.Open != nil:
		o := e.Open
		verb := "open"
		if o.Rename {
			verb = "rename-onto"
		}
		mode := "read"
		if o.Write {
			mode = "write"
		}
		extra := ""
		if o.CrossNS {
			extra = " cross-mount-ns"
		}
		return fmt.Sprintf("%s %s (%s%s)", verb, o.Path, mode, extra)
	case e.Ptrace != nil:
		return fmt.Sprintf("%s -> pid %d", e.Ptrace.Request, e.Ptrace.Target)
	case e.Dup != nil:
		return fmt.Sprintf("dup2 socket(%s) -> fd %d", e.Dup.Peer, e.Dup.NewFD)
	case e.Sys != nil:
		s := e.Sys
		parts := []string{s.Name}
		for _, v := range []string{s.S1, s.S2, s.S3} {
			if v != "" {
				parts = append(parts, v)
			}
		}
		if len(s.Flags) > 0 {
			parts = append(parts, strings.Join(s.Flags, "|"))
		}
		return strings.Join(parts, " ")
	case e.CPU != nil:
		return fmt.Sprintf("cpu %.0f%% for %s", e.CPU.Percent, e.CPU.Window)
	}
	return e.Type.String()
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
