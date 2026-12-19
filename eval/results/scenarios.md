# Lab scenarios

Detected 25/25 (100.0%). Kernel drops: 0.

| ID | Scenario | Category | Detected | Rules fired |
| --- | --- | --- | --- | --- |
| S01 | Web command injection runs recon commands | web shell | yes | NJ-WEB-001, NJ-WEB-002 |
| S02 | Web command injection opens a bash /dev/tcp reverse shell | reverse shell | yes | NJ-RSH-001, NJ-RSH-003, NJ-RSH-004, NJ-RSH-007, NJ-WEB-001 |
| S03 | Python reverse shell (socket dup2 onto stdio, then /bin/sh) | reverse shell | yes | NJ-MIN-002, NJ-RSH-001, NJ-RSH-003, NJ-RSH-004 |
| S04 | mkfifo + netcat pipeline shell | reverse shell | yes | NJ-RSH-006 |
| S05 | Shell piped from a download (curl | sh) | execution | yes | NJ-EXE-003 |
| S06 | Filesystem mount from a container with CAP_SYS_ADMIN | container escape | yes | NJ-ESC-001 |
| S07 | Mount then chroot inside a container | container escape | yes | NJ-ESC-001, NJ-ESC-010, NJ-ESC-011, NJ-ESC-021 |
| S08 | Namespace change inside a container (unshare, nsenter) | container escape | yes | NJ-ESC-001, NJ-ESC-007, NJ-ESC-011 |
| S09 | Host file read through /proc/1/root from a host-PID container | container escape | yes | NJ-ESC-002 |
| S10 | Docker API socket used from inside a container | container escape | yes | NJ-ESC-006 |
| S11 | cgroup v1 release_agent written from a privileged container | container escape | yes | NJ-ESC-001 |
| S12 | Kernel module load attempted from a container | container escape | yes | NJ-ESC-008 |
| S13 | Renamed miner dropped in /tmp, connects to pool, burns CPU | crypto-mining | yes | NJ-EXE-001, NJ-MIN-002, NJ-MIN-003, NJ-MIN-004, NJ-MIN-005 |
| S14 | Miner launched with pool URL and miner flags | crypto-mining | yes | NJ-MIN-001, NJ-MIN-002 |
| S15 | ptrace attach and memory write to another process | process injection | yes | NJ-PTR-001, NJ-PTR-002, NJ-PTR-010 |
| S16 | Another process's memory read via /proc/<pid>/mem | process injection | yes | NJ-PTR-001, NJ-PTR-002, NJ-PTR-003, NJ-PTR-010 |
| S17 | Program executed from an anonymous memfd | defense evasion | yes | NJ-EXE-002 |
| S18 | /etc/shadow read in a container | credential access | yes | NJ-CRD-001 |
| S19 | SSH private key copied | credential access | yes | NJ-CRD-002 |
| S20 | Key appended to authorized_keys | persistence | yes | NJ-PER-001 |
| S21 | Cron job dropped in /etc/cron.d | persistence | yes | NJ-PER-002 |
| S22 | /etc/ld.so.preload written | persistence | yes | NJ-PER-004 |
| S23 | Local account created | persistence | yes | NJ-PER-006 |
| S24 | Shell history wiped | defense evasion | yes | NJ-EVA-001 |
| S25 | SUID bit set on a copied binary | privilege escalation | yes | NJ-EXE-004 |
