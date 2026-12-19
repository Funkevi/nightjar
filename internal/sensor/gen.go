package sensor

// bpf2go compiles bpf/nightjar.bpf.c with clang and embeds the object, plus Go
// mirrors of the event structs, into nightjar_x86_bpfel.go.
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -target amd64 -type event_hdr -type exec_event -type fork_event -type exit_event -type connect_event -type open_event -type ptrace_event -type dup_event -type sys_event -type path_key -type watch_val -type stats nightjar ../../bpf/nightjar.bpf.c -- -I../../bpf -O2 -g -Wall
