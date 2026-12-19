// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * Nightjar kernel sensor.
 *
 * Design rules that keep the overhead low:
 *  - one ring buffer, fixed-size records, no per-event allocation;
 *  - filter in the kernel: file opens are only reported when the resolved
 *    path hits an LPM-trie watch list (one map lookup), when a process in a
 *    container touches a file from another mount namespace, or for
 *    /proc/<pid>/mem. dup2/ptrace/syscall probes drop uninteresting calls
 *    before reserving ring-buffer space;
 *  - rarely-called syscalls only (mount, setns, unshare, init_module ...).
 *
 * The agent's own pid is filtered out so it never observes itself.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "nightjar.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Keep every event type in BTF so bpf2go can generate Go mirrors of them. */
const struct event_hdr *_t_hdr __attribute__((unused));
const struct exec_event *_t_exec __attribute__((unused));
const struct fork_event *_t_fork __attribute__((unused));
const struct exit_event *_t_exit __attribute__((unused));
const struct connect_event *_t_connect __attribute__((unused));
const struct open_event *_t_open __attribute__((unused));
const struct ptrace_event *_t_ptrace __attribute__((unused));
const struct dup_event *_t_dup __attribute__((unused));
const struct sys_event *_t_sys __attribute__((unused));
const struct stats *_t_stats __attribute__((unused));

/* Set by the agent before load. */
const volatile __u32 self_tgid = 0;   /* agent pid, in the agent's pid namespace */
const volatile __u32 agent_pidns = 0; /* inode of the agent's pid namespace */
const volatile __u32 host_mntns = 0;

#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10

#define S_IFMT 00170000
#define S_IFSOCK 0140000
#define S_IFREG 0100000
#define S_IFDIR 0040000
#define S_IFCHR 0020000
#define S_IFIFO 0010000

#define PF_KTHREAD 0x00200000
#define FMODE_WRITE 0x2
/* do_open_execat() opens the binary with this bit in f_flags. */
#define FMODE_EXEC_FLAG 0x20

#define PTRACE_POKETEXT 4
#define PTRACE_POKEDATA 5
#define PTRACE_POKEUSER 6
#define PTRACE_SETREGS 13
#define PTRACE_ATTACH 16
#define PTRACE_SEIZE 0x4206

#define BPF_PROG_LOAD_CMD 5

#define container_of_core(ptr, type, member) \
	((type *)((void *)(ptr) - bpf_core_field_offset(type, member)))

/* ------------------------------------------------------------------ maps */

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 16 * 1024 * 1024);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct stats);
} stats_map SEC(".maps");

/* Watched path prefixes; filled by the agent from the rules file. */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 1024);
	__type(key, struct path_key);
	__type(value, struct watch_val);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} watch_paths SEC(".maps");

/* Watched path suffixes, stored reversed so an LPM lookup on the reversed
 * path matches the end of it ("/.ssh/authorized_keys" under any home). */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 256);
	__type(key, struct path_key);
	__type(value, struct watch_val);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} watch_suffix SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct path_key);
} rev_scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct path_key);
} rename_scratch SEC(".maps");

/* tid -> resolved path of the binary being exec'd (set in file_open, used in sched_process_exec). */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, __u32);
	__type(value, struct exe_path);
} pending_exec SEC(".maps");

/* tid -> connect() arguments, so the event can carry the return code. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, __u32);
	__type(value, struct conn_args);
} pending_conn SEC(".maps");

/* Per-CPU scratch buffers, too big for the 512-byte BPF stack. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct path_key);
} open_scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct exe_path);
} exec_scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct path_key);
} unix_scratch SEC(".maps");

/* --------------------------------------------------------------- helpers */

static __always_inline void count(__u32 type, bool dropped)
{
	__u32 zero = 0;
	struct stats *s = bpf_map_lookup_elem(&stats_map, &zero);
	if (!s)
		return;
	if (dropped)
		s->dropped++;
	else if (type < EV_MAX)
		s->emitted[type]++;
}

static __always_inline void *reserve(__u64 size, __u32 type)
{
	void *e = bpf_ringbuf_reserve(&events, size, 0);
	if (!e)
		count(type, true);
	return e;
}

/*
 * Batched wakeups. Waking the reader on every record costs an IPI per event,
 * which under a hypervisor is a VM exit: measured at ~20 us per fork/exit/exec
 * on WSL2. Records are submitted silently, and the reader is only woken once a
 * backlog builds up. The agent also polls on a short deadline, so a lone
 * event still reaches it within that interval.
 */
#define WAKEUP_BYTES (256 * 1024)

static __always_inline void submit(void *e, __u32 type)
{
	__u64 flags = bpf_ringbuf_query(&events, BPF_RB_AVAIL_DATA) >= WAKEUP_BYTES ?
		BPF_RB_FORCE_WAKEUP : BPF_RB_NO_WAKEUP;
	bpf_ringbuf_submit(e, flags);
	count(type, false);
}

/*
 * Pid numbers as the agent sees them. bpf_get_current_pid_tgid() returns
 * numbers from the initial pid namespace, but the agent may live in a nested
 * one (a WSL2 distro, or a container with hostPID off), where /proc uses
 * different numbers. Walk struct pid's per-level numbers to find the level
 * that belongs to the agent's namespace. 0 = not visible to the agent.
 */
#define MAX_PIDNS_LEVELS 6
static __always_inline __u32 pid_in_agent_ns(struct pid *p)
{
	if (!p)
		return 0;
	unsigned int level = BPF_CORE_READ(p, level);
	/* Fully unrolled and without a data-dependent exit: 6.6-era verifiers
	 * can trip over precision backtracking (EFAULT) on the loop form. */
#pragma unroll
	for (int i = 0; i < MAX_PIDNS_LEVELS; i++) {
		struct upid up = {};
		bpf_core_read(&up, sizeof(up), &p->numbers[i]);
		if (i <= level && BPF_CORE_READ(up.ns, ns.inum) == agent_pidns)
			return up.nr;
	}
	return 0;
}

static __always_inline __u32 task_tgid_ns(struct task_struct *t)
{
	return pid_in_agent_ns(BPF_CORE_READ(t, group_leader, thread_pid));
}

static __always_inline __u32 task_tid_ns(struct task_struct *t)
{
	return pid_in_agent_ns(BPF_CORE_READ(t, thread_pid));
}

/* The task's tgid in the agent's view, or 0 if it is the agent itself or
 * lives outside the agent's pid namespace. Call before reserving. */
static __always_inline __u32 visible_pid(struct task_struct *t)
{
	__u32 pid = task_tgid_ns(t);
	if (pid == self_tgid)
		return 0;
	return pid;
}

static __always_inline void fill_hdr(struct event_hdr *h, __u32 type, struct task_struct *t, __u32 pid)
{
	__u64 ug = bpf_get_current_uid_gid();

	h->ts_ns = bpf_ktime_get_boot_ns();
	h->cgroup_id = bpf_get_current_cgroup_id();
	h->type = type;
	h->pid = pid;
	h->tid = task_tid_ns(t);
	h->ppid = task_tgid_ns(BPF_CORE_READ(t, real_parent));
	h->uid = (__u32)ug;
	h->gid = ug >> 32;
	h->euid = BPF_CORE_READ(t, cred, euid.val);
	h->mntns = BPF_CORE_READ(t, nsproxy, mnt_ns, ns.inum);

	struct pid *p = BPF_CORE_READ(t, thread_pid);
	unsigned int level = BPF_CORE_READ(p, level);
	struct upid up = {};
	bpf_core_read(&up, sizeof(up), &p->numbers[level & 31]);
	h->nspid = up.nr;
	h->pidns = BPF_CORE_READ(up.ns, ns.inum);

	bpf_get_current_comm(h->comm, sizeof(h->comm));
}

static __always_inline struct file *task_fd_file(struct task_struct *t, int fd)
{
	struct files_struct *files = BPF_CORE_READ(t, files);
	if (!files || fd < 0)
		return NULL;
	struct fdtable *fdt = BPF_CORE_READ(files, fdt);
	if (!fdt)
		return NULL;
	unsigned int max = BPF_CORE_READ(fdt, max_fds);
	if ((unsigned int)fd >= max)
		return NULL;
	struct file **arr = BPF_CORE_READ(fdt, fd);
	struct file *f = NULL;
	bpf_core_read(&f, sizeof(f), &arr[fd]);
	return f;
}

static __always_inline __u8 file_kind(struct file *f)
{
	if (!f)
		return FD_NONE;
	umode_t mode = BPF_CORE_READ(f, f_inode, i_mode);
	switch (mode & S_IFMT) {
	case S_IFSOCK:
		return FD_SOCKET;
	case S_IFIFO:
		return FD_PIPE;
	case S_IFREG:
		return FD_FILE;
	case S_IFDIR:
		return FD_DIR;
	case S_IFCHR: {
		dev_t rdev = BPF_CORE_READ(f, f_inode, i_rdev);
		__u32 major = rdev >> 20;
		/* 136-143 = /dev/pts/N, 4 = ttyN, 5 = /dev/tty, console, ptmx */
		if ((major >= 136 && major <= 143) || major == 4 || major == 5)
			return FD_TTY;
		return FD_CHAR;
	}
	default:
		return FD_OTHER;
	}
}

/* Remote end and type of the socket behind a file. */
static __always_inline void sock_peer(struct file *f, __u8 *family, __u16 *port, __u8 *addr,
				      __u16 *stype)
{
	struct socket *sock = BPF_CORE_READ(f, private_data);
	if (!sock)
		return;
	if (stype)
		*stype = BPF_CORE_READ(sock, type);
	struct sock *sk = BPF_CORE_READ(sock, sk);
	if (!sk)
		return;
	__u16 fam = BPF_CORE_READ(sk, __sk_common.skc_family);
	*family = (__u8)fam;
	*port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	if (fam == AF_INET) {
		__u32 d = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		__builtin_memcpy(addr, &d, 4);
	} else if (fam == AF_INET6) {
		BPF_CORE_READ_INTO(addr, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
	}
}

/* ---------------------------------------------------------------- process */

SEC("tracepoint/syscalls/sys_enter_execve")
int enter_execve(void *ctx)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	bpf_map_delete_elem(&pending_exec, &tid);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_execveat")
int enter_execveat(void *ctx)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	bpf_map_delete_elem(&pending_exec, &tid);
	return 0;
}

SEC("tracepoint/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
{
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	/* A thread other than the leader can exec; it then takes the leader's
	 * pid. The pending path was stored under the old (global) tid. */
	__u32 old = ctx->old_pid;
	struct exe_path *p = bpf_map_lookup_elem(&pending_exec, &old);
	__u32 pid = visible_pid(t);
	if (!pid) {
		if (p)
			bpf_map_delete_elem(&pending_exec, &old);
		return 0;
	}
	struct exec_event *e = reserve(sizeof(*e), EV_EXEC);
	if (!e)
		return 0;
	fill_hdr(&e->hdr, EV_EXEC, t, pid);
	e->flags = 0;
	e->_pad = 0;
	e->filename[0] = 0;
	e->exe[0] = 0;

	unsigned int off = ctx->__data_loc_filename & 0xFFFF;
	bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), (void *)ctx + off);

	if (p) {
		bpf_probe_read_kernel_str(e->exe, sizeof(e->exe), p->path);
		bpf_map_delete_elem(&pending_exec, &old);
		e->flags |= EXEC_F_EXE;
	}

	struct mm_struct *mm = BPF_CORE_READ(t, mm);
	unsigned long as = BPF_CORE_READ(mm, arg_start);
	unsigned long ae = BPF_CORE_READ(mm, arg_end);
	__u64 len = ae > as ? ae - as : 0;
	if (len > MAX_ARGS) {
		len = MAX_ARGS;
		e->flags |= EXEC_F_ARGS_TRUNC;
	}
	barrier_var(len);
	if (len > MAX_ARGS)
		len = MAX_ARGS;
	e->args_len = 0;
	if (len > 0 && bpf_probe_read_user(e->args, len, (void *)as) == 0)
		e->args_len = len;

	e->stdin_family = 0;
	e->stdin_port = 0;
	__builtin_memset(e->stdin_addr, 0, sizeof(e->stdin_addr));
	for (int i = 0; i < 3; i++) {
		struct file *f = task_fd_file(t, i);
		e->fd_kind[i] = file_kind(f);
		if (i == 0 && e->fd_kind[0] == FD_SOCKET)
			sock_peer(f, &e->stdin_family, &e->stdin_port, e->stdin_addr, NULL);
	}
	submit(e, EV_EXEC);
	return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(handle_fork, struct task_struct *parent, struct task_struct *child)
{
	/* Threads are not new processes. */
	if (BPF_CORE_READ(child, pid) != BPF_CORE_READ(child, tgid))
		return 0;
	if (BPF_CORE_READ(child, flags) & PF_KTHREAD)
		return 0;
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	__u32 pid = visible_pid(t);
	if (!pid)
		return 0;
	struct fork_event *e = reserve(sizeof(*e), EV_FORK);
	if (!e)
		return 0;
	fill_hdr(&e->hdr, EV_FORK, t, pid);
	e->child_pid = task_tgid_ns(child);
	e->_pad = 0;
	submit(e, EV_FORK);
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(handle_exit, struct task_struct *p)
{
	if (BPF_CORE_READ(p, flags) & PF_KTHREAD)
		return 0;
	/* Only when the last thread of the group goes away. */
	if (BPF_CORE_READ(p, signal, live.counter) != 0)
		return 0;
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	__u32 pid = visible_pid(t);
	if (!pid)
		return 0;
	struct exit_event *e = reserve(sizeof(*e), EV_EXIT);
	if (!e)
		return 0;
	fill_hdr(&e->hdr, EV_EXIT, t, pid);
	e->exit_code = BPF_CORE_READ(p, exit_code);
	e->_pad = 0;
	submit(e, EV_EXIT);
	return 0;
}

/* ------------------------------------------------------------------ files */

static __always_inline bool is_proc_mem(const char *d, long n)
{
	/* "/proc/<pid>/mem" -- n counts the trailing NUL */
	if (n < 12 || n > MAX_PATH)
		return false;
	if (d[0] != '/' || d[1] != 'p' || d[2] != 'r' || d[3] != 'o' || d[4] != 'c' || d[5] != '/')
		return false;
	long i = (n - 5) & (MAX_PATH - 1);
	return d[i] == '/' && d[(i + 1) & (MAX_PATH - 1)] == 'm' &&
	       d[(i + 2) & (MAX_PATH - 1)] == 'e' && d[(i + 3) & (MAX_PATH - 1)] == 'm';
}

/* Prefix match on k (n = length including NUL); returns the watch id or 0. */
static __always_inline __u32 prefix_match(struct path_key *k, long n, __u32 need)
{
	k->prefixlen = (n - 1) * 8;
	struct watch_val *w = bpf_map_lookup_elem(&watch_paths, k);
	if (w && (w->flags & need))
		return w->id;
	return 0;
}

/* Suffix match: reverse the path and look it up in watch_suffix. */
static __always_inline __u32 suffix_match(struct path_key *k, long n, __u32 need)
{
	__u32 zero = 0;
	struct path_key *r = bpf_map_lookup_elem(&rev_scratch, &zero);
	if (!r)
		return 0;
	long len = n - 1;
	if (len <= 0 || len >= MAX_PATH)
		return 0;
	for (int i = 0; i < MAX_PATH; i++) {
		if (i >= len)
			break;
		r->data[i] = k->data[(len - 1 - i) & (MAX_PATH - 1)];
	}
	r->prefixlen = len * 8;
	struct watch_val *w = bpf_map_lookup_elem(&watch_suffix, r);
	if (w && (w->flags & need))
		return w->id;
	return 0;
}

SEC("fentry/security_file_open")
int BPF_PROG(on_file_open, struct file *file)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u32 zero = 0;
	__u32 fflags = BPF_CORE_READ(file, f_flags);

	/* The binary being exec'd: remember its resolved path for sched_process_exec. */
	if (fflags & FMODE_EXEC_FLAG) {
		__u32 tid = (__u32)id;
		if (bpf_map_lookup_elem(&pending_exec, &tid))
			return 0; /* keep the first (the script, not its interpreter) */
		struct exe_path *buf = bpf_map_lookup_elem(&exec_scratch, &zero);
		if (!buf)
			return 0;
		if (bpf_d_path(&file->f_path, buf->path, sizeof(buf->path)) > 0)
			bpf_map_update_elem(&pending_exec, &tid, buf, BPF_NOEXIST);
		return 0;
	}

	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	if (BPF_CORE_READ(t, flags) & PF_KTHREAD)
		return 0;

	__u32 flags = 0;
	__u32 file_mntns = 0;
	__u32 cur_mntns = BPF_CORE_READ(t, nsproxy, mnt_ns, ns.inum);
	if (cur_mntns != host_mntns) {
		/* A containerised process opening a file whose mount belongs to a
		 * different mount namespace (e.g. the host's, via /proc/1/root). */
		struct vfsmount *vm = BPF_CORE_READ(file, f_path.mnt);
		struct mount *m = container_of_core(vm, struct mount, mnt);
		file_mntns = BPF_CORE_READ(m, mnt_ns, ns.inum);
		if (file_mntns && file_mntns != cur_mntns)
			flags |= OPEN_F_CROSSNS;
	}

	struct path_key *k = bpf_map_lookup_elem(&open_scratch, &zero);
	if (!k)
		return 0;
	long n = bpf_d_path(&file->f_path, k->data, sizeof(k->data));
	if (n <= 1)
		return 0;

	__u32 fmode = BPF_CORE_READ(file, f_mode);
	bool write = fmode & FMODE_WRITE;
	if (write)
		flags |= OPEN_F_WRITE;

	__u32 need = write ? (WATCH_READ | WATCH_WRITE) : WATCH_READ;
	__u32 watch_id = prefix_match(k, n, need);
	/* Suffix lookups cost a reverse copy, so only do them for writes. */
	if (!watch_id && write)
		watch_id = suffix_match(k, n, WATCH_WRITE);
	if (watch_id)
		flags |= OPEN_F_WATCH;
	if (is_proc_mem(k->data, n))
		flags |= OPEN_F_PROCMEM;

	if (!(flags & (OPEN_F_WATCH | OPEN_F_CROSSNS | OPEN_F_PROCMEM)))
		return 0;
	__u32 pid = visible_pid(t);
	if (!pid)
		return 0;

	struct open_event *e = reserve(sizeof(*e), EV_OPEN);
	if (!e)
		return 0;
	fill_hdr(&e->hdr, EV_OPEN, t, pid);
	e->f_flags = fflags;
	e->flags = flags;
	e->watch_id = watch_id;
	e->file_mntns = file_mntns;
	bpf_probe_read_kernel_str(e->path, sizeof(e->path), k->data);
	submit(e, EV_OPEN);
	return 0;
}

/* rename(2) family: "sed -i", "useradd" and editors replace files by renaming a
 * temp file over them, which never opens the target. Only absolute targets are
 * checked; a relative target would need the cwd resolved. */
static __always_inline int on_rename(__u64 newname)
{
	__u32 zero = 0;
	struct path_key *k = bpf_map_lookup_elem(&rename_scratch, &zero);
	if (!k)
		return 0;
	long n = bpf_probe_read_user_str(k->data, sizeof(k->data), (void *)newname);
	if (n <= 1 || k->data[0] != '/')
		return 0;
	__u32 id = prefix_match(k, n, WATCH_READ | WATCH_WRITE);
	if (!id)
		id = suffix_match(k, n, WATCH_WRITE);
	if (!id)
		return 0;
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	__u32 pid = visible_pid(t);
	if (!pid)
		return 0;
	struct open_event *e = reserve(sizeof(*e), EV_OPEN);
	if (!e)
		return 0;
	fill_hdr(&e->hdr, EV_OPEN, t, pid);
	e->f_flags = 0;
	e->flags = OPEN_F_WATCH | OPEN_F_WRITE | OPEN_F_RENAME;
	e->watch_id = id;
	e->file_mntns = 0;
	bpf_probe_read_kernel_str(e->path, sizeof(e->path), k->data);
	submit(e, EV_OPEN);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_rename")
int enter_rename(struct trace_event_raw_sys_enter *ctx)
{
	return on_rename(ctx->args[1]);
}

SEC("tracepoint/syscalls/sys_enter_renameat")
int enter_renameat(struct trace_event_raw_sys_enter *ctx)
{
	return on_rename(ctx->args[3]);
}

SEC("tracepoint/syscalls/sys_enter_renameat2")
int enter_renameat2(struct trace_event_raw_sys_enter *ctx)
{
	return on_rename(ctx->args[3]);
}

/* ---------------------------------------------------------------- network */

SEC("tracepoint/syscalls/sys_enter_connect")
int enter_connect(struct trace_event_raw_sys_enter *ctx)
{
	struct conn_args a = {
		.fd = (__s32)ctx->args[0],
		.addr = ctx->args[1],
		.len = (__u32)ctx->args[2],
	};
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	bpf_map_update_elem(&pending_conn, &tid, &a, BPF_ANY);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_connect")
int exit_connect(struct trace_event_raw_sys_exit *ctx)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	struct conn_args *ap = bpf_map_lookup_elem(&pending_conn, &tid);
	if (!ap)
		return 0;
	struct conn_args a = *ap;
	bpf_map_delete_elem(&pending_conn, &tid);

	__u16 family = 0;
	if (bpf_probe_read_user(&family, sizeof(family), (void *)a.addr))
		return 0;
	if (family != AF_INET && family != AF_INET6 && family != AF_UNIX)
		return 0;

	__u32 zero = 0;
	struct path_key *k = NULL;
	if (family == AF_UNIX) {
		/* Only report unix sockets on the watch list (docker.sock and friends). */
		k = bpf_map_lookup_elem(&unix_scratch, &zero);
		if (!k)
			return 0;
		long n = bpf_probe_read_user_str(k->data, 108, (void *)(a.addr + 2));
		if (n <= 1 || k->data[0] == 0)
			return 0; /* abstract socket */
		k->prefixlen = (n - 1) * 8;
		struct watch_val *w = bpf_map_lookup_elem(&watch_paths, k);
		if (!w || !(w->flags & WATCH_UNIX))
			return 0;
	}

	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	__u32 pid = visible_pid(t);
	if (!pid)
		return 0;
	struct connect_event *e = reserve(sizeof(*e), EV_CONNECT);
	if (!e)
		return 0;
	fill_hdr(&e->hdr, EV_CONNECT, t, pid);
	e->fd = a.fd;
	e->ret = (__s32)ctx->ret;
	e->family = family;
	e->port = 0;
	e->sock_type = 0;
	e->_pad = 0;
	e->_pad2 = 0;
	__builtin_memset(e->addr, 0, sizeof(e->addr));
	e->unix_path[0] = 0;

	if (family == AF_INET) {
		struct sockaddr_in sin = {};
		bpf_probe_read_user(&sin, sizeof(sin), (void *)a.addr);
		e->port = bpf_ntohs(sin.sin_port);
		__builtin_memcpy(e->addr, &sin.sin_addr.s_addr, 4);
	} else if (family == AF_INET6) {
		struct sockaddr_in6 sin6 = {};
		bpf_probe_read_user(&sin6, sizeof(sin6), (void *)a.addr);
		e->port = bpf_ntohs(sin6.sin6_port);
		__builtin_memcpy(e->addr, &sin6.sin6_addr.in6_u.u6_addr8, 16);
	} else if (k) {
		bpf_probe_read_kernel_str(e->unix_path, sizeof(e->unix_path), k->data);
	}

	struct file *f = task_fd_file(t, a.fd);
	if (f) {
		struct socket *sock = BPF_CORE_READ(f, private_data);
		if (sock)
			e->sock_type = BPF_CORE_READ(sock, type);
	}
	submit(e, EV_CONNECT);
	return 0;
}

/* A socket duplicated onto stdin/stdout/stderr: the core of most reverse shells. */
static __always_inline int on_dup(int oldfd, int newfd)
{
	if (newfd < 0 || newfd > 2)
		return 0;
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	struct file *f = task_fd_file(t, oldfd);
	if (file_kind(f) != FD_SOCKET)
		return 0;
	__u32 pid = visible_pid(t);
	if (!pid)
		return 0;
	struct dup_event *e = reserve(sizeof(*e), EV_DUP);
	if (!e)
		return 0;
	fill_hdr(&e->hdr, EV_DUP, t, pid);
	e->oldfd = oldfd;
	e->newfd = newfd;
	e->old_kind = FD_SOCKET;
	e->family = 0;
	e->port = 0;
	e->_pad = 0;
	__builtin_memset(e->addr, 0, sizeof(e->addr));
	sock_peer(f, &e->family, &e->port, e->addr, NULL);
	submit(e, EV_DUP);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_dup2")
int enter_dup2(struct trace_event_raw_sys_enter *ctx)
{
	return on_dup((int)ctx->args[0], (int)ctx->args[1]);
}

SEC("tracepoint/syscalls/sys_enter_dup3")
int enter_dup3(struct trace_event_raw_sys_enter *ctx)
{
	return on_dup((int)ctx->args[0], (int)ctx->args[1]);
}

/* ------------------------------------------------------------------ ptrace */

static __always_inline int emit_ptrace(__u64 request, __u32 target, __u64 addr, __u32 kind)
{
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	__u32 pid = visible_pid(t);
	if (!pid)
		return 0;
	struct ptrace_event *e = reserve(sizeof(*e), EV_PTRACE);
	if (!e)
		return 0;
	fill_hdr(&e->hdr, EV_PTRACE, t, pid);
	e->request = request;
	e->addr = addr;
	e->target_pid = target;
	e->kind = kind;
	submit(e, EV_PTRACE);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_ptrace")
int enter_ptrace(struct trace_event_raw_sys_enter *ctx)
{
	__u64 req = ctx->args[0];
	if (req != PTRACE_ATTACH && req != PTRACE_SEIZE && req != PTRACE_POKETEXT &&
	    req != PTRACE_POKEDATA && req != PTRACE_POKEUSER && req != PTRACE_SETREGS)
		return 0;
	return emit_ptrace(req, (__u32)ctx->args[1], ctx->args[2], 0);
}

SEC("tracepoint/syscalls/sys_enter_process_vm_writev")
int enter_process_vm_writev(struct trace_event_raw_sys_enter *ctx)
{
	return emit_ptrace(0, (__u32)ctx->args[0], 0, 1);
}

/* ------------------------------------------------- rare, high-signal calls */

static __always_inline struct sys_event *sys_begin(__u32 sys)
{
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	__u32 pid = visible_pid(t);
	if (!pid)
		return NULL;
	struct sys_event *e = reserve(sizeof(*e), EV_SYSCALL);
	if (!e)
		return NULL;
	fill_hdr(&e->hdr, EV_SYSCALL, t, pid);
	e->sys = sys;
	e->_pad = 0;
	e->args[0] = e->args[1] = e->args[2] = 0;
	e->s1[0] = e->s2[0] = e->s3[0] = 0;
	return e;
}

static __always_inline void sys_str(char *dst, __u32 size, __u64 uptr)
{
	if (uptr)
		bpf_probe_read_user_str(dst, size, (void *)uptr);
}

SEC("tracepoint/syscalls/sys_enter_mount")
int enter_mount(struct trace_event_raw_sys_enter *ctx)
{
	struct sys_event *e = sys_begin(SYS_MOUNT);
	if (!e)
		return 0;
	sys_str(e->s1, SYS_STR, ctx->args[0]); /* source */
	sys_str(e->s2, SYS_STR, ctx->args[1]); /* target */
	sys_str(e->s3, 32, ctx->args[2]);      /* fstype */
	e->args[0] = ctx->args[3];             /* flags */
	submit(e, EV_SYSCALL);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_fsopen")
int enter_fsopen(struct trace_event_raw_sys_enter *ctx)
{
	struct sys_event *e = sys_begin(SYS_FSOPEN);
	if (!e)
		return 0;
	sys_str(e->s3, 32, ctx->args[0]); /* fstype */
	submit(e, EV_SYSCALL);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_move_mount")
int enter_move_mount(struct trace_event_raw_sys_enter *ctx)
{
	struct sys_event *e = sys_begin(SYS_MOVE_MOUNT);
	if (!e)
		return 0;
	sys_str(e->s1, SYS_STR, ctx->args[1]); /* from_pathname */
	sys_str(e->s2, SYS_STR, ctx->args[3]); /* to_pathname */
	e->args[0] = ctx->args[4];
	submit(e, EV_SYSCALL);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_setns")
int enter_setns(struct trace_event_raw_sys_enter *ctx)
{
	struct sys_event *e = sys_begin(SYS_SETNS);
	if (!e)
		return 0;
	e->args[0] = ctx->args[0]; /* fd */
	e->args[1] = ctx->args[1]; /* nstype */
	submit(e, EV_SYSCALL);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_unshare")
int enter_unshare(struct trace_event_raw_sys_enter *ctx)
{
	struct sys_event *e = sys_begin(SYS_UNSHARE);
	if (!e)
		return 0;
	e->args[0] = ctx->args[0]; /* flags */
	submit(e, EV_SYSCALL);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_init_module")
int enter_init_module(struct trace_event_raw_sys_enter *ctx)
{
	struct sys_event *e = sys_begin(SYS_INIT_MODULE);
	if (!e)
		return 0;
	e->args[0] = ctx->args[1]; /* len */
	sys_str(e->s1, SYS_STR, ctx->args[2]);
	submit(e, EV_SYSCALL);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_finit_module")
int enter_finit_module(struct trace_event_raw_sys_enter *ctx)
{
	struct sys_event *e = sys_begin(SYS_FINIT_MODULE);
	if (!e)
		return 0;
	e->args[0] = ctx->args[0]; /* fd */
	sys_str(e->s1, SYS_STR, ctx->args[1]);
	struct file *f = task_fd_file((struct task_struct *)bpf_get_current_task(), (int)ctx->args[0]);
	if (f) {
		struct dentry *d = BPF_CORE_READ(f, f_path.dentry);
		const unsigned char *name = BPF_CORE_READ(d, d_name.name);
		bpf_probe_read_kernel_str(e->s2, SYS_STR, name);
	}
	submit(e, EV_SYSCALL);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_memfd_create")
int enter_memfd_create(struct trace_event_raw_sys_enter *ctx)
{
	struct sys_event *e = sys_begin(SYS_MEMFD_CREATE);
	if (!e)
		return 0;
	sys_str(e->s1, SYS_STR, ctx->args[0]); /* name */
	e->args[0] = ctx->args[1];             /* flags */
	submit(e, EV_SYSCALL);
	return 0;
}

#define AF_PACKET_ 17
#define SOCK_RAW_ 3
#define AF_NETLINK_ 16

/* Raw and packet sockets: sniffers, and backdoors that listen with a BPF
 * filter on a packet socket instead of binding a port. ICMP over SOCK_RAW
 * (ping without the dgram socket) is let through and decided by rules. */
SEC("tracepoint/syscalls/sys_enter_socket")
int enter_socket(struct trace_event_raw_sys_enter *ctx)
{
	__u64 family = ctx->args[0], type = ctx->args[1] & 0xf;
	if (family == AF_NETLINK_)
		return 0;
	if (family != AF_PACKET_ && type != SOCK_RAW_)
		return 0;
	struct sys_event *e = sys_begin(SYS_SOCKET_RAW);
	if (!e)
		return 0;
	e->args[0] = family;
	e->args[1] = ctx->args[1];
	e->args[2] = ctx->args[2]; /* protocol */
	submit(e, EV_SYSCALL);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_bpf")
int enter_bpf(struct trace_event_raw_sys_enter *ctx)
{
	if (ctx->args[0] != BPF_PROG_LOAD_CMD)
		return 0;
	struct sys_event *e = sys_begin(SYS_BPF_PROG_LOAD);
	if (!e)
		return 0;
	e->args[0] = ctx->args[0];
	submit(e, EV_SYSCALL);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_open_by_handle_at")
int enter_open_by_handle_at(struct trace_event_raw_sys_enter *ctx)
{
	struct sys_event *e = sys_begin(SYS_OPEN_BY_HANDLE);
	if (!e)
		return 0;
	e->args[0] = ctx->args[0];
	e->args[1] = ctx->args[2];
	submit(e, EV_SYSCALL);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_pivot_root")
int enter_pivot_root(struct trace_event_raw_sys_enter *ctx)
{
	struct sys_event *e = sys_begin(SYS_PIVOT_ROOT);
	if (!e)
		return 0;
	sys_str(e->s1, SYS_STR, ctx->args[0]);
	sys_str(e->s2, SYS_STR, ctx->args[1]);
	submit(e, EV_SYSCALL);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_chroot")
int enter_chroot(struct trace_event_raw_sys_enter *ctx)
{
	struct sys_event *e = sys_begin(SYS_CHROOT);
	if (!e)
		return 0;
	sys_str(e->s1, SYS_STR, ctx->args[0]);
	submit(e, EV_SYSCALL);
	return 0;
}
