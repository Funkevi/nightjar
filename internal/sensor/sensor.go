// Package sensor loads the eBPF programs, attaches them, and turns ring-buffer
// records into event.Event values.
package sensor

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/Funkevi/nightjar/internal/event"
	"github.com/Funkevi/nightjar/internal/proctree"
)

// Watch flags, mirrored from bpf/nightjar.h.
const (
	WatchRead  = 0x1
	WatchWrite = 0x2
	WatchUnix  = 0x4
)

const (
	openFWatch   = 0x1
	openFCrossNS = 0x2
	openFProcMem = 0x4
	openFWrite   = 0x8
	openFRename  = 0x10
	execFExe     = 0x1
	execFTrunc   = 0x2
	maxPath      = 256
)

// Watch is one entry of the kernel-side path filter.
type Watch struct {
	Path   string
	Suffix bool
	ID     uint32
	Flags  uint32
}

type Sensor struct {
	objs     nightjarObjects
	links    []link.Link
	rd       *ringbuf.Reader
	boot     time.Time
	log      *slog.Logger
	Attached []string
	Skipped  []string
	Decoded  uint64
	BadRecs  uint64
}

type attachSpec struct {
	group, name string // tracepoint; group == "" means BTF tracing (fentry / tp_btf)
	prog        *ebpf.Program
	required    bool
}

// New loads and attaches everything. hostMntNs is the host's mount namespace
// inode; the sensor marks file opens that cross out of a container's namespace.
func New(watches []Watch, hostMntNs, agentPidNs uint32, log *slog.Logger) (*Sensor, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock: %w", err)
	}
	spec, err := loadNightjar()
	if err != nil {
		return nil, err
	}
	if err := spec.Variables["self_tgid"].Set(uint32(os.Getpid())); err != nil {
		return nil, err
	}
	if err := spec.Variables["agent_pidns"].Set(agentPidNs); err != nil {
		return nil, err
	}
	if err := spec.Variables["host_mntns"].Set(hostMntNs); err != nil {
		return nil, err
	}

	s := &Sensor{log: log}
	if err := spec.LoadAndAssign(&s.objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("verifier rejected program: %+v", ve)
		}
		return nil, fmt.Errorf("load: %w", err)
	}
	if err := s.loadWatches(watches); err != nil {
		s.Close()
		return nil, err
	}

	p := &s.objs.nightjarPrograms
	specs := []attachSpec{
		{"sched", "sched_process_exec", p.HandleExec, true},
		{"", "sched_process_fork", p.HandleFork, true},
		{"", "sched_process_exit", p.HandleExit, true},
		{"syscalls", "sys_enter_execve", p.EnterExecve, false},
		{"syscalls", "sys_enter_execveat", p.EnterExecveat, false},
		{"", "security_file_open", p.OnFileOpen, false},
		{"syscalls", "sys_enter_connect", p.EnterConnect, false},
		{"syscalls", "sys_exit_connect", p.ExitConnect, false},
		{"syscalls", "sys_enter_dup2", p.EnterDup2, false},
		{"syscalls", "sys_enter_dup3", p.EnterDup3, false},
		{"syscalls", "sys_enter_ptrace", p.EnterPtrace, false},
		{"syscalls", "sys_enter_process_vm_writev", p.EnterProcessVmWritev, false},
		{"syscalls", "sys_enter_rename", p.EnterRename, false},
		{"syscalls", "sys_enter_renameat", p.EnterRenameat, false},
		{"syscalls", "sys_enter_renameat2", p.EnterRenameat2, false},
		{"syscalls", "sys_enter_mount", p.EnterMount, false},
		{"syscalls", "sys_enter_fsopen", p.EnterFsopen, false},
		{"syscalls", "sys_enter_move_mount", p.EnterMoveMount, false},
		{"syscalls", "sys_enter_setns", p.EnterSetns, false},
		{"syscalls", "sys_enter_unshare", p.EnterUnshare, false},
		{"syscalls", "sys_enter_init_module", p.EnterInitModule, false},
		{"syscalls", "sys_enter_finit_module", p.EnterFinitModule, false},
		{"syscalls", "sys_enter_memfd_create", p.EnterMemfdCreate, false},
		{"syscalls", "sys_enter_socket", p.EnterSocket, false},
		{"syscalls", "sys_enter_bpf", p.EnterBpf, false},
		{"syscalls", "sys_enter_open_by_handle_at", p.EnterOpenByHandleAt, false},
		{"syscalls", "sys_enter_pivot_root", p.EnterPivotRoot, false},
		{"syscalls", "sys_enter_chroot", p.EnterChroot, false},
	}
	for _, a := range specs {
		var l link.Link
		var err error
		if a.group == "" {
			l, err = link.AttachTracing(link.TracingOptions{Program: a.prog})
		} else {
			l, err = link.Tracepoint(a.group, a.name, a.prog, nil)
		}
		if err != nil {
			if a.required {
				s.Close()
				return nil, fmt.Errorf("attach %s: %w", a.name, err)
			}
			s.Skipped = append(s.Skipped, a.name)
			log.Warn("probe not attached", "probe", a.name, "err", err)
			continue
		}
		s.links = append(s.links, l)
		s.Attached = append(s.Attached, a.name)
	}

	s.rd, err = ringbuf.NewReader(s.objs.Events)
	if err != nil {
		s.Close()
		return nil, err
	}
	s.anchor()
	return s, nil
}

// anchor maps CLOCK_BOOTTIME (ring-buffer timestamps) to wall time. The wall
// clock gets stepped (NTP, or WSL syncing with the host, by seconds at a time),
// so decode redoes this for every record: two vDSO clock reads, ~50 ns.
func (s *Sensor) anchor() {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts)
	now := time.Now()
	s.boot = now.Add(-time.Duration(ts.Nano()))
}

func (s *Sensor) loadWatches(ws []Watch) error {
	for _, w := range ws {
		p := w.Path
		if len(p) == 0 || len(p) >= maxPath {
			return fmt.Errorf("watch path %q: bad length", p)
		}
		if w.Suffix {
			p = reverse(p)
		}
		var key nightjarPathKey
		key.Prefixlen = uint32(len(p) * 8)
		for i := 0; i < len(p); i++ {
			key.Data[i] = int8(p[i])
		}
		val := nightjarWatchVal{Id: w.ID, Flags: w.Flags}
		m := s.objs.WatchPaths
		if w.Suffix {
			m = s.objs.WatchSuffix
		}
		if err := m.Put(&key, &val); err != nil {
			return fmt.Errorf("watch %q: %w", w.Path, err)
		}
	}
	return nil
}

func reverse(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

// PollInterval bounds how long an event can sit in the ring buffer before the
// agent reads it when the kernel side has not woken the reader.
const PollInterval = 20 * time.Millisecond

// Run reads the ring buffer until ctx is cancelled.
func (s *Sensor) Run(ctx context.Context, out chan<- *event.Event) error {
	go func() {
		<-ctx.Done()
		s.rd.Close()
	}()
	var rec ringbuf.Record
	// The kernel side submits without waking us until a backlog builds up
	// (see submit() in nightjar.bpf.c), so poll on a short deadline too.
	s.rd.SetDeadline(time.Now().Add(PollInterval))
	for {
		if err := s.rd.ReadInto(&rec); err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				s.rd.SetDeadline(time.Now().Add(PollInterval))
				continue
			}
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			return err
		}
		ev := s.decode(rec.RawSample)
		if ev == nil {
			s.BadRecs++
			continue
		}
		s.Decoded++
		select {
		case out <- ev:
		case <-ctx.Done():
			return nil
		}
	}
}

// KernelStats sums the per-CPU counters: events emitted per type and drops
// (ring buffer full).
func (s *Sensor) KernelStats() (emitted map[string]uint64, dropped uint64, err error) {
	var per []nightjarStats
	if err = s.objs.StatsMap.Lookup(uint32(0), &per); err != nil {
		return nil, 0, err
	}
	emitted = map[string]uint64{}
	for _, c := range per {
		for t, v := range c.Emitted {
			if v > 0 {
				emitted[event.Type(t).String()] += v
			}
		}
		dropped += c.Dropped
	}
	return emitted, dropped, nil
}

// ProgramIDs returns the kernel ids of the loaded programs, for bpftool stats.
func (s *Sensor) ProgramIDs() map[string]uint32 {
	out := map[string]uint32{}
	p := &s.objs.nightjarPrograms
	for name, prog := range map[string]*ebpf.Program{
		"handle_exec": p.HandleExec, "handle_fork": p.HandleFork, "handle_exit": p.HandleExit,
		"on_file_open": p.OnFileOpen, "enter_connect": p.EnterConnect, "exit_connect": p.ExitConnect,
		"enter_dup2": p.EnterDup2, "enter_dup3": p.EnterDup3, "enter_execve": p.EnterExecve,
	} {
		if info, err := prog.Info(); err == nil {
			if id, ok := info.ID(); ok {
				out[name] = uint32(id)
			}
		}
	}
	return out
}

func (s *Sensor) Close() {
	for _, l := range s.links {
		l.Close()
	}
	if s.rd != nil {
		s.rd.Close()
	}
	s.objs.Close()
}

// ------------------------------------------------------------------ decode

func cstr(b []int8) string {
	bs := unsafe.Slice((*byte)(unsafe.Pointer(unsafe.SliceData(b))), len(b))
	for i, c := range bs {
		if c == 0 {
			return string(bs[:i])
		}
	}
	return string(bs)
}

func as[T any](raw []byte) *T {
	var zero T
	if len(raw) < int(unsafe.Sizeof(zero)) {
		return nil
	}
	return (*T)(unsafe.Pointer(&raw[0]))
}

func inetAddr(family uint16, a [16]uint8) netip.Addr {
	switch family {
	case unix.AF_INET:
		return netip.AddrFrom4([4]byte{a[0], a[1], a[2], a[3]})
	case unix.AF_INET6:
		return netip.AddrFrom16(a).Unmap()
	}
	return netip.Addr{}
}

func familyName(f uint16) string {
	switch f {
	case unix.AF_INET:
		return "inet"
	case unix.AF_INET6:
		return "inet6"
	case unix.AF_UNIX:
		return "unix"
	}
	return fmt.Sprintf("af%d", f)
}

func sockTypeName(t uint16) string {
	switch t {
	case unix.SOCK_STREAM:
		return "stream"
	case unix.SOCK_DGRAM:
		return "dgram"
	case unix.SOCK_RAW:
		return "raw"
	case unix.SOCK_SEQPACKET:
		return "seqpacket"
	}
	return ""
}

var ptraceNames = map[uint64]string{
	4: "poketext", 5: "pokedata", 6: "pokeuser", 13: "setregs", 16: "attach", 0x4206: "seize",
}

var sysNames = map[uint32]string{
	1: "mount", 2: "fsopen", 3: "move_mount", 4: "setns", 5: "unshare", 6: "init_module",
	7: "finit_module", 8: "memfd_create", 9: "bpf_prog_load", 10: "open_by_handle_at",
	11: "pivot_root", 12: "chroot", 13: "socket_raw",
}

var nsFlags = []struct {
	bit  uint64
	name string
}{
	{unix.CLONE_NEWNS, "mnt"}, {unix.CLONE_NEWUSER, "user"}, {unix.CLONE_NEWPID, "pid"},
	{unix.CLONE_NEWNET, "net"}, {unix.CLONE_NEWUTS, "uts"}, {unix.CLONE_NEWIPC, "ipc"},
	{unix.CLONE_NEWCGROUP, "cgroup"}, {unix.CLONE_NEWTIME, "time"},
}

func decodeNsFlags(v uint64) []string {
	var out []string
	for _, f := range nsFlags {
		if v&f.bit != 0 {
			out = append(out, f.name)
		}
	}
	return out
}

func (s *Sensor) decode(raw []byte) *event.Event {
	h := as[nightjarEventHdr](raw)
	if h == nil {
		return nil
	}
	s.anchor()
	ev := &event.Event{
		Type: event.Type(h.Type), Time: s.boot.Add(time.Duration(h.TsNs)),
		Pid: h.Pid, Tid: h.Tid, PPid: h.Ppid, UID: h.Uid, GID: h.Gid, EUID: h.Euid,
		MntNs: h.Mntns, PidNs: h.Pidns, NsPid: h.Nspid, CgroupID: h.CgroupId, Comm: cstr(h.Comm[:]),
	}
	switch ev.Type {
	case event.Exec:
		e := as[nightjarExecEvent](raw)
		if e == nil {
			return nil
		}
		n := int(e.ArgsLen)
		if n > len(e.Args) {
			n = len(e.Args)
		}
		argBytes := unsafe.Slice((*byte)(unsafe.Pointer(&e.Args[0])), n)
		x := &event.ExecData{
			Filename:      cstr(e.Filename[:]),
			Args:          proctree.SplitArgs(argBytes),
			ArgsTruncated: e.Flags&execFTrunc != 0,
		}
		if e.Flags&execFExe != 0 {
			x.Exe = cstr(e.Exe[:])
		}
		if x.Exe == "" {
			x.Exe = x.Filename
		}
		for i := 0; i < 3; i++ {
			x.FD[i] = event.FDKind(e.FdKind[i])
		}
		if fam := uint16(e.StdinFamily); fam == unix.AF_INET || fam == unix.AF_INET6 {
			x.StdinPeer = netip.AddrPortFrom(inetAddr(fam, e.StdinAddr), e.StdinPort).String()
		}
		ev.Exec = x
	case event.Fork:
		e := as[nightjarForkEvent](raw)
		if e == nil {
			return nil
		}
		ev.Fork = &event.ForkData{Child: e.ChildPid}
	case event.Exit:
		e := as[nightjarExitEvent](raw)
		if e == nil {
			return nil
		}
		ev.Exit = &event.ExitData{Code: e.ExitCode}
	case event.Connect:
		e := as[nightjarConnectEvent](raw)
		if e == nil {
			return nil
		}
		ev.Connect = &event.ConnectData{
			FD: e.Fd, Ret: e.Ret, Family: familyName(e.Family), Addr: inetAddr(e.Family, e.Addr),
			Port: e.Port, SockType: sockTypeName(e.SockType), UnixPath: cstr(e.UnixPath[:]),
		}
	case event.Open:
		e := as[nightjarOpenEvent](raw)
		if e == nil {
			return nil
		}
		ev.Open = &event.OpenData{
			Path: cstr(e.Path[:]), FFlags: e.F_flags,
			Write:   e.Flags&openFWrite != 0,
			Trunc:   e.F_flags&unix.O_TRUNC != 0,
			Rename:  e.Flags&openFRename != 0,
			Watched: e.Flags&openFWatch != 0, WatchID: e.WatchId,
			CrossNS: e.Flags&openFCrossNS != 0, ProcMem: e.Flags&openFProcMem != 0,
			FileMntNs: e.FileMntns,
		}
	case event.Ptrace:
		e := as[nightjarPtraceEvent](raw)
		if e == nil {
			return nil
		}
		req := ptraceNames[e.Request]
		if e.Kind == 1 {
			req = "process_vm_writev"
		}
		ev.Ptrace = &event.PtraceData{Request: req, Target: e.TargetPid, Addr: e.Addr}
	case event.Dup:
		e := as[nightjarDupEvent](raw)
		if e == nil {
			return nil
		}
		fam := uint16(e.Family)
		d := &event.DupData{OldFD: e.Oldfd, NewFD: e.Newfd}
		if fam == unix.AF_INET || fam == unix.AF_INET6 {
			d.Inet = true
			d.Peer = netip.AddrPortFrom(inetAddr(fam, e.Addr), e.Port).String()
		} else {
			d.Peer = familyName(fam)
		}
		ev.Dup = d
	case event.Syscall:
		e := as[nightjarSysEvent](raw)
		if e == nil {
			return nil
		}
		sd := &event.SysData{
			Name: sysNames[e.Sys], Args: e.Args,
			S1: cstr(e.S1[:]), S2: cstr(e.S2[:]), S3: cstr(e.S3[:]),
		}
		switch sd.Name {
		case "unshare":
			sd.Flags = decodeNsFlags(e.Args[0])
		case "setns":
			sd.Flags = decodeNsFlags(e.Args[1])
			if len(sd.Flags) == 0 {
				sd.Flags = []string{"any"}
			}
		}
		ev.Sys = sd
	default:
		return nil
	}
	return ev
}

// Describe lists what got attached, for the start-up banner.
func (s *Sensor) Describe() string {
	msg := fmt.Sprintf("%d probes attached", len(s.Attached))
	if len(s.Skipped) > 0 {
		msg += " (skipped: " + strings.Join(s.Skipped, ", ") + ")"
	}
	return msg
}
