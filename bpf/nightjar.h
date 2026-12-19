/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Event layouts shared between the eBPF programs and the Go agent.
 * The Go side gets these through bpf2go (-type ...), so keep every field
 * fixed-width and keep padding explicit. */
#ifndef NIGHTJAR_H
#define NIGHTJAR_H

#define TASK_COMM_LEN 16
#define MAX_PATH 256 /* also the LPM trie key size limit */
#define MAX_ARGS 512
#define SYS_STR 128

enum event_type {
	EV_EXEC = 1,
	EV_FORK = 2,
	EV_EXIT = 3,
	EV_CONNECT = 4,
	EV_OPEN = 5,
	EV_PTRACE = 6,
	EV_DUP = 7,
	EV_SYSCALL = 8,
	EV_MAX = 9,
};

/* What kind of file a descriptor points at. */
enum fd_kind {
	FD_NONE = 0,
	FD_FILE = 1,
	FD_PIPE = 2,
	FD_SOCKET = 3,
	FD_TTY = 4,
	FD_CHAR = 5,
	FD_DIR = 6,
	FD_OTHER = 7,
};

/* Rarely-called syscalls we report on (container escape / evasion signals). */
enum sys_id {
	SYS_MOUNT = 1,
	SYS_FSOPEN = 2,
	SYS_MOVE_MOUNT = 3,
	SYS_SETNS = 4,
	SYS_UNSHARE = 5,
	SYS_INIT_MODULE = 6,
	SYS_FINIT_MODULE = 7,
	SYS_MEMFD_CREATE = 8,
	SYS_BPF_PROG_LOAD = 9,
	SYS_OPEN_BY_HANDLE = 10,
	SYS_PIVOT_ROOT = 11,
	SYS_CHROOT = 12,
	SYS_SOCKET_RAW = 13,   /* socket(AF_PACKET, ...) or socket(..., SOCK_RAW, ...) */
};

/* watch_val.flags */
#define WATCH_READ 0x1  /* report any open */
#define WATCH_WRITE 0x2 /* report opens for writing */
#define WATCH_UNIX 0x4  /* report AF_UNIX connect() to this path */

/* exec_event.flags */
#define EXEC_F_EXE 0x1        /* exe resolved with bpf_d_path */
#define EXEC_F_ARGS_TRUNC 0x2 /* argv longer than MAX_ARGS */

/* open_event.flags */
#define OPEN_F_WATCH 0x1    /* matched a watched path prefix */
#define OPEN_F_CROSSNS 0x2  /* file lives in another mount namespace */
#define OPEN_F_PROCMEM 0x4  /* /proc/<pid>/mem */
#define OPEN_F_WRITE 0x8    /* opened for writing */
#define OPEN_F_RENAME 0x10  /* a rename onto a watched path, not an open */

struct event_hdr {
	__u64 ts_ns; /* CLOCK_BOOTTIME */
	__u64 cgroup_id;
	__u32 type;
	__u32 pid; /* tgid */
	__u32 tid;
	__u32 ppid;
	__u32 uid;
	__u32 gid;
	__u32 euid;
	__u32 mntns;
	__u32 pidns;
	__u32 nspid; /* pid as seen inside its own pid namespace */
	char comm[TASK_COMM_LEN];
};

struct exec_event {
	struct event_hdr hdr;
	__u32 args_len;
	__u32 flags;
	__u8 fd_kind[3];  /* stdin, stdout, stderr */
	__u8 stdin_family;
	__u16 stdin_port; /* remote port of a socket on stdin */
	__u16 _pad;
	__u8 stdin_addr[16];
	char filename[MAX_PATH]; /* as passed to execve */
	char exe[MAX_PATH];      /* resolved absolute path */
	char args[MAX_ARGS];     /* NUL-separated argv */
};

struct fork_event {
	struct event_hdr hdr;
	__u32 child_pid;
	__u32 _pad;
};

struct exit_event {
	struct event_hdr hdr;
	__u32 exit_code;
	__u32 _pad;
};

struct connect_event {
	struct event_hdr hdr;
	__s32 fd;
	__s32 ret;
	__u16 family;
	__u16 port;
	__u16 sock_type;
	__u16 _pad;
	__u8 addr[16];
	char unix_path[108];
	__u32 _pad2;
};

struct open_event {
	struct event_hdr hdr;
	__u32 f_flags;
	__u32 flags;
	__u32 watch_id;
	__u32 file_mntns;
	char path[MAX_PATH];
};

struct ptrace_event {
	struct event_hdr hdr;
	__u64 request;
	__u64 addr;
	__u32 target_pid;
	__u32 kind; /* 0 = ptrace, 1 = process_vm_writev */
};

struct dup_event {
	struct event_hdr hdr;
	__s32 oldfd;
	__s32 newfd;
	__u8 old_kind;
	__u8 family;
	__u16 port;
	__u32 _pad;
	__u8 addr[16];
};

struct sys_event {
	struct event_hdr hdr;
	__u32 sys;
	__u32 _pad;
	__u64 args[3];
	char s1[SYS_STR];
	char s2[SYS_STR];
	char s3[32];
};

struct path_key {
	__u32 prefixlen;
	char data[MAX_PATH];
};

struct watch_val {
	__u32 id;
	__u32 flags;
};

struct exe_path {
	char path[MAX_PATH];
};

struct conn_args {
	__u64 addr; /* user pointer to sockaddr */
	__s32 fd;
	__u32 len;
};

struct stats {
	__u64 emitted[EV_MAX];
	__u64 dropped;
};

#endif
