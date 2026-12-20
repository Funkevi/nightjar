<div align="center">

# Nightjar

**eBPF runtime threat detection for Linux hosts and containers**

Kernel-level syscall telemetry · rules that link several events into one attack chain · a single static Go binary

[![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)](go.mod)
[![eBPF](https://img.shields.io/badge/eBPF-CO--RE%20%2B%20BTF-orange)](bpf/nightjar.bpf.c)
[![Kernel](https://img.shields.io/badge/kernel-%E2%89%A5%205.15-informational)](#requirements)
[![Rules](https://img.shields.io/badge/rules-59-blueviolet)](rules/default.yaml)
[![License](https://img.shields.io/badge/license-MIT%20%2F%20GPL--2.0%20(BPF)-green)](#license)

<img src="docs/img/demo.gif" alt="Nightjar detecting live attacks" width="900">

</div>

---

Nightjar is a lightweight runtime security agent in the spirit of Falco. eBPF programs inside the kernel
watch `execve`, `connect`, `open`, `ptrace`, `dup2`, `mount`, `setns` and a dozen other security-relevant
syscalls. A Go agent turns that stream into alerts: a shell spawned by a web server, a container escape, a
crypto-miner, a reverse shell, process injection, credential theft, persistence.

What sets it apart from a plain syscall filter is the **sequence engine**. A reverse shell is not one
syscall but a chain: an outbound `connect`, then a `dup2` of that socket onto stdin/stdout, then a shell
`exec`. Nightjar follows such chains across processes along the process tree and raises **one** alert
that shows the whole story:

```text
12:26:42.394  CRITICAL  NJ-RSH-004 Reverse shell to 127.0.0.1:4446: /usr/bin/dash (pid 901) under python3
    process  /usr/bin/dash pid=901 uid=0  host
    lineage  systemd(1) > SessionLeader(703) > bash(705) > bash(861) > timeout(899) > python3(900) > sh(901)
    chain    ├─ [connect] python3(900) connect stream 127.0.0.1:4446 ret=0
             ├─ [redirect] python3(900) dup2 socket(127.0.0.1:4446) -> fd 0
             └─ [shell] sh(901) exec /usr/bin/dash -i (stdin=127.0.0.1:4446)
    att&ck   T1059.004, T1071, T1095
```

<sub>Real output from the smoke test (`lab/smoke.sh`), unedited apart from trimming two WSL init processes from the lineage.</sub>

## Contents

- [Results at a glance](#results-at-a-glance)
- [Architecture](#architecture)
- [What makes it different](#what-makes-it-different)
- [Detections](#detections)
- [Quick start](#quick-start)
- [Writing rules](#writing-rules)
- [Evaluation](#evaluation) — lab scenarios, Atomic Red Team, false positives, CPU overhead
- [Live demo](#live-demo)
- [Desktop console (Windows .exe)](#desktop-console-windows-exe)
- [Deploying](#deploying)
- [Limitations](#limitations)
- [Repository layout](#repository-layout)

## Results at a glance

All numbers come from real runs on a real kernel (Linux <!--KERNEL-->6.6.87.2-microsoft-standard-WSL2<!--/KERNEL-->, 12 vCPU), reproducible with `make eval`.
Raw outputs live in [`eval/results/`](eval/results/).

| Measure | Result |
| --- | --- |
| Lab attack scenarios detected (web shell, reverse shells, container escapes, mining, injection, persistence) | **<!--SCEN-->25/25 (100.0%)<!--/SCEN-->** |
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) Linux tests that raised an alert | **<!--ART-->111/274 (40.5%)<!--/ART-->** |
| ATT&CK techniques with at least one alerting Atomic test | **<!--ART_TECH-->35/75 (46.7%)<!--/ART_TECH-->** |
| False positives during a real benign workload (builds, package installs, web traffic, container churn) | **<!--FP-->18 alerts in 31 min (35.4/hour)<!--/FP-->** |
| Throughput change under syscall storms (stress-ng exec / fork / open / connect) | **<!--OVH-->-11.1% worst case (open), -7.3% exec, -5.9% fork, +9.2% sock<!--/OVH-->** |
| Agent CPU and memory during the 30-minute benign workload | **<!--IDLECPU-->1.8% of one core, 45 MB RSS<!--/IDLECPU-->** |
| Kernel ring-buffer drops across every run | **<!--DROPS-->0<!--/DROPS-->** |

## Architecture

<img src="docs/img/architecture.svg" alt="Nightjar architecture" width="100%">

**Kernel side** ([`bpf/nightjar.bpf.c`](bpf/nightjar.bpf.c), ~980 lines of CO-RE C, 28 programs). Programs attach to
scheduler tracepoints (`sched_process_exec/fork/exit`), syscall tracepoints, and `fentry/security_file_open`. They do as
much filtering and enrichment in the kernel as possible, so user space only sees events that matter:

- **Path filtering in the kernel.** The rule files' `watch:` section is compiled into two LPM tries: one keyed on path
  prefixes, and one on *reversed* paths, so "ends with `/release_agent`" is also a single trie lookup. Only matching
  opens (plus a few always-interesting ones) reach the ring buffer.
- **Accurate executable paths.** Rather than trusting `argv[0]` or the `filename` argument, the exec handler records
  the file the kernel actually opened with `__FMODE_EXEC` (`bpf_d_path`), so symlinks, `/proc/self/fd/N` and memfd
  executions resolve to what really ran.
- **Standard-stream context at exec time.** For every exec the kernel reports what fds 0, 1 and 2 are (file, pipe,
  socket, tty…) and the peer address of a socket on stdin. That is what lets a rule say "a shell whose stdin is a
  TCP connection to 10.0.0.5:4444" without having to see the earlier syscalls.
- **Namespace awareness.** Each event carries the mount and PID namespace, the innermost PID, and the cgroup id. Opens
  of files that belong to a *different* mount namespace than the opener's (a container reading host files through
  `/proc/1/root`) are flagged in the kernel. PIDs are translated into the agent's own PID namespace by walking
  `struct pid`'s `numbers[]`, so the agent works inside a container or a nested namespace (such as WSL2).
- **Connect outcomes, not attempts.** `connect` entry and exit are paired, so rules see the return code.

**User side** (Go, [`cilium/ebpf`](https://github.com/cilium/ebpf), no cgo, one static binary):

- **Sensor** loads the object with variables (`self_tgid`, `agent_pidns`, `host_mntns`) set before load, attaches
  programs (optional ones degrade gracefully), and decodes ring-buffer records with zero-copy casts.
- **Process tree** seeded from `/proc` and then kept current from fork/exec/exit events. Lineage of exited
  processes is kept while they still have live children, so a chain survives its parent exiting.
- **Container resolver** maps the cgroup v2 id (the cgroup directory's inode) to a container id, name, image and
  Kubernetes pod UID (Docker, containerd, CRI-O, Podman path formats).
- **CPU monitor** samples per-process CPU and emits synthetic `cpu` events for sustained use, so mining rules can
  combine "what it is" with "what it does".
- **Rule engine** compiles YAML rules into [`expr`](https://github.com/expr-lang/expr) programs, indexes them by event
  type (worked out from each condition's AST), and runs sequence rules as small state machines keyed by process.

## What makes it different

1. **Multi-event chains with process relationships.** Sequence rules match an ordered set of steps within a time
   window, and each step declares how it must relate to the earlier ones: `lineage` (same process or a
   descendant), `same_process`, `related` (shares an ancestor), `container`, or `any`. The reverse-shell chain above
   joins a `connect` in `python3` to an `exec` in its child `sh`. Five such chains ship by default: reverse shell,
   release_agent container escape, mount-then-chroot escape, dropped-binary-to-pool-to-sustained-CPU mining, and
   ptrace attach-then-write injection.
2. **The kernel does the expensive filtering.** File activity is filtered with LPM tries *inside* the kernel, and the
   agent's own activity is dropped there, so the user-space cost is proportional to interesting events, not to all
   syscalls. Ring-buffer wakeups are batched: waking the reader on every record measured at over 20 µs per
   fork/exit event under a hypervisor, and batching cut that by 7×. See [CPU overhead](#4-cpu-overhead).
3. **Behaviour-based mining detection.** Miners get renamed. `NJ-MIN-003` does not care about the name: a binary
   dropped in a writable directory, which then connects out, and then burns CPU, all within the same process
   lineage.
4. **Container-escape coverage beyond "privileged container".** Mounts, namespace changes, `release_agent` writes,
   kernel helper hijacks, `open_by_handle_at` (Shocker), runtime-socket use, cross-namespace file opens through
   `/proc/<pid>/root`, kernel module loads and `chroot` are all separate kernel signals.
5. **Rules drive the kernel.** One YAML file both describes detections and declares which paths the kernel should
   watch. Adding a rule about a new sensitive file is a YAML change, not a kernel change.
6. **Reproducible evaluation.** Every claim in this README is backed by a script in [`eval/`](eval/) and its raw
   output in [`eval/results/`](eval/results/).

## Detections

59 rules in [`rules/default.yaml`](rules/default.yaml), each mapped to MITRE ATT&CK:

| Family | Rules | Examples |
| --- | --- | --- |
| Web shells | 2 | shell or recon/download tool under `apache2`, `nginx`, `httpd`, `php-fpm`, `gunicorn`, `uwsgi`, `tomcat`, … |
| Reverse shells | 7 | shell/interpreter with a socket on stdin, socket `dup2`'d onto stdio, `/dev/tcp` redirection, netcat `-e`, network tool piped into a shell, **connect → dup2 → exec chain** |
| Container escape | 13 | mount in a container, cross-namespace host file open, `release_agent` write, usermode-helper hijack, runtime socket use, `setns`/`unshare`, module load, `open_by_handle_at`, `chroot`/`pivot_root`, **two escape chains** |
| Crypto-mining | 5 | miner names and flags, pool ports, sustained CPU from temp dirs or shells in containers, **dropped binary → pool → CPU chain** |
| Process injection | 4 | `ptrace` attach/seize, `POKEDATA`/`SETREGS`, `process_vm_writev`, `/proc/<pid>/mem` of another process, **attach → write chain** |
| Execution & evasion | 15 | memfd (fileless) execution, binaries run from `/tmp` in containers, `curl \| sh`, base64-decoded payloads into a shell, GTFOBins shell escapes, SUID/capabilities set, scanners, history or log wiping, security services stopped, `chattr -i`, timestomping, whitespace-disguised paths, `rm -rf /` |
| Credential access & persistence | 11 | `/etc/shadow`, SSH private keys, `find` sweeps for cloud/CI/SSH/TLS secrets, `authorized_keys`, cron, systemd units, `ld.so.preload`, shell profiles, account DB, PAM/sshd config, transient systemd timers |
| Network | 1 | raw and packet sockets (sniffers, BPF-filter backdoors) |
| Discovery | 1 | SUID/SGID binary reconnaissance (`find -perm -4000`) |

## Quick start

### Requirements

- Linux ≥ 5.15 with BTF (`/sys/kernel/btf/vmlinux`), which covers Ubuntu 22.04+, Debian 12+, RHEL 9+ and WSL2.
- Root, or `CAP_BPF` + `CAP_PERFMON` + `CAP_SYS_RESOURCE`.
- To build: Go ≥ 1.22. To regenerate the eBPF object: clang ≥ 14 and bpftool.

### Build and run

```bash
git clone https://github.com/Funkevi/nightjar && cd nightjar
go build -o bin/nightjar ./cmd/nightjar     # the compiled eBPF object is checked in
sudo ./bin/nightjar run -rules rules -alerts alerts.jsonl
```

To rebuild the eBPF object from source against your kernel's BTF:

```bash
make build          # bpftool btf dump → vmlinux.h → bpf2go → go build
make test lint      # unit tests and rule validation
```

On Windows, everything runs inside a WSL2 distro: `lab/setup-wsl.sh` installs the full toolchain.

### Command line

```text
nightjar run   -rules DIR|FILE  [-alerts FILE] [-json] [-min-severity medium] [-events FILE]
               [-stats FILE] [-stats-interval 30s] [-cpu-threshold 60] [-log-file FILE] [-duration 10m]
nightjar lint  -rules DIR|FILE      # compile every rule, report errors and a summary
nightjar version
```

Alerts go to the console (coloured, with lineage and chain) and/or as JSON lines, one per alert:

```json
{
  "time": "2026-12-19T17:11:59.857676208Z",
  "rule_id": "NJ-RSH-004",
  "rule": "Reverse shell chain: outbound connection, socket on stdio, shell",
  "severity": "critical",
  "mitre": ["T1059.004", "T1071", "T1095"],
  "message": "Reverse shell to 172.18.0.3:4444: /usr/bin/bash (pid 1315) under bash",
  "event": "exec /usr/bin/bash -i (stdin=172.18.0.3:4444)",
  "process": {
    "pid": 1315, "ppid": 1314, "name": "bash", "exe": "/usr/bin/bash", "cmdline": "bash -i", "uid": 33, "euid": 33,
    "ancestry": "systemd(1) > containerd-shim(637) > apache2(696) > apache2(820) > sh(1312) > bash(1314) > bash(1315)"
  },
  "container": { "id": "e5be89778721", "name": "nj-web", "image": "nightjar-lab-web", "runtime": "docker" },
  "chain": [
    { "step": "connect",  "time": "2026-12-19T17:11:59.857437048Z", "pid": 1315, "comm": "bash", "event": "connect stream 172.18.0.3:4444 ret=0" },
    { "step": "redirect", "time": "2026-12-19T17:11:59.857443456Z", "pid": 1315, "comm": "bash", "event": "dup2 socket(172.18.0.3:4444) -> fd 1" },
    { "step": "shell",    "time": "2026-12-19T17:11:59.857676208Z", "pid": 1315, "comm": "bash", "event": "exec /usr/bin/bash -i (stdin=172.18.0.3:4444)" }
  ]
}
```

<sub>A real alert from the scenario run ([`eval/results/scenarios-alerts.jsonl`](eval/results/scenarios-alerts.jsonl)),
re-indented: a `bash -i >& /dev/tcp/…` reverse shell injected through the lab web app, running as `www-data` (uid 33)
inside the `nj-web` container. The whole chain took 0.24 ms.</sub>

## Writing rules

Rules are YAML. Conditions are [`expr`](https://expr-lang.org) expressions over the event and its context
(`proc`, `parent`, `ancestors`, `container`, `net`, `file`, `ptrace`, `dup`, `sys`, `cpu`). Lists and macros keep
them readable:

```yaml
lists:
  shells: [sh, bash, dash, zsh, ksh, ash, mksh, fish, tcsh, csh, busybox]
  web_servers: [nginx, apache2, httpd, lighttpd, caddy, php-cgi, uwsgi, gunicorn, tomcat, catalina.sh, traefik, haproxy]

macros:
  is_shell: (proc.name in $shells || proc.exe_name in $shells)
  under_web_server: 'any(ancestors, # in $web_servers || # startsWith "php-fpm")'
  inet_stream_connect: (type == "connect" && net.family in ["inet", "inet6"] && net.sock_type == "stream" && net.success)

watch:                       # compiled into the kernel's LPM tries
  - {path: /etc/shadow, on: [read, write]}
  - {suffix: /release_agent, on: [write]}

rules:
  - id: NJ-WEB-001
    name: Shell spawned by a web server
    severity: high
    mitre: [T1505.003, T1059.004]
    when: type == "exec" && $is_shell && $under_web_server
    output: 'Shell {{proc.exe}} spawned under web server ({{join(ancestors[0:4], " < ")}}): {{proc.cmdline}}'

  - id: NJ-RSH-004
    name: 'Reverse shell chain: outbound connection, socket on stdio, shell'
    severity: critical
    mitre: [T1059.004, T1071, T1095]
    sequence:
      within: 60s
      steps:
        - id: connect
          when: $inet_stream_connect
        - id: redirect
          relation: lineage          # same process or a descendant of the step before
          when: type == "dup" && dup.inet
        - id: shell
          relation: lineage
          when: type == "exec" && ($is_shell || proc.name in $interpreters)
    output: 'Reverse shell to {{proc.stdin_peer}}: {{proc.exe}} (pid {{proc.pid}}) under {{parent.name}}'
```

`nightjar lint` compiles every rule and reports errors with the rule id.

## Evaluation

All four suites run against the live agent on a real kernel. Methodology and scripts are in [`eval/`](eval/).

### Test lab

[`lab/docker-compose.yml`](lab/docker-compose.yml) brings up an isolated bridge network with:

- **`nj-web`**: Apache + PHP 8.3 with a deliberately vulnerable "ping" page (OS command injection, CWE-78).
- **`nj-victim`**: Ubuntu 24.04 with common tools and a real SSH key pair, where scenarios and Atomic tests run.
- **`nj-listener`**: the remote end, which catches shells on :4444 (sends `id; exit`), runs a pool-like JSON-RPC
  endpoint on :3333, and serves a one-line script on :8000.

Attack payloads are harmless (`id`, `/bin/true`, a CPU loop) and every target is inside the lab. The processes,
syscalls, sockets and namespaces they produce are real, and that is what the detector sees.

### 1. Lab attack scenarios

[`eval/scenarios.yaml`](eval/scenarios.yaml) has 25 scenarios. Each runs as a real command, and its time window is
matched against the alerts the agent raised. A scenario counts as detected only if one of its *expected* rules fires.

<!--SCEN_TABLE-->
| # | Scenario | Category | ATT&CK | Detected | Rules that fired |
| --- | --- | --- | --- | --- | --- |
| S01 | Web command injection runs recon commands | web shell | T1190, T1505.003 | ✅ | `NJ-WEB-001`, `NJ-WEB-002` |
| S02 | Web command injection opens a bash /dev/tcp reverse shell | reverse shell | T1190, T1059.004 | ✅ | `NJ-RSH-001`, `NJ-RSH-003`, `NJ-RSH-004`, `NJ-RSH-007`, `NJ-WEB-001` |
| S03 | Python reverse shell (socket dup2 onto stdio, then /bin/sh) | reverse shell | T1059.006, T1059.004 | ✅ | `NJ-MIN-002`, `NJ-RSH-001`, `NJ-RSH-003`, `NJ-RSH-004` |
| S04 | mkfifo + netcat pipeline shell | reverse shell | T1059.004, T1095 | ✅ | `NJ-RSH-006` |
| S05 | Shell piped from a download (curl \| sh) | execution | T1105, T1059.004 | ✅ | `NJ-EXE-003` |
| S06 | Filesystem mount from a container with CAP_SYS_ADMIN | container escape | T1611 | ✅ | `NJ-ESC-001` |
| S07 | Mount then chroot inside a container | container escape | T1611 | ✅ | `NJ-ESC-001`, `NJ-ESC-010`, `NJ-ESC-011`, `NJ-ESC-021` |
| S08 | Namespace change inside a container (unshare, nsenter) | container escape | T1611 | ✅ | `NJ-ESC-001`, `NJ-ESC-007`, `NJ-ESC-011` |
| S09 | Host file read through /proc/1/root from a host-PID container | container escape | T1611 | ✅ | `NJ-ESC-002` |
| S10 | Docker API socket used from inside a container | container escape | T1611, T1610 | ✅ | `NJ-ESC-006` |
| S11 | cgroup v1 release_agent written from a privileged container | container escape | T1611 | ✅ | `NJ-ESC-001` |
| S12 | Kernel module load attempted from a container | container escape | T1547.006, T1611 | ✅ | `NJ-ESC-008` |
| S13 | Renamed miner dropped in /tmp, connects to pool, burns CPU | crypto-mining | T1496 | ✅ | `NJ-EXE-001`, `NJ-MIN-002`, `NJ-MIN-003`, `NJ-MIN-004`, `NJ-MIN-005` |
| S14 | Miner launched with pool URL and miner flags | crypto-mining | T1496 | ✅ | `NJ-MIN-001`, `NJ-MIN-002` |
| S15 | ptrace attach and memory write to another process | process injection | T1055.008 | ✅ | `NJ-PTR-001`, `NJ-PTR-002`, `NJ-PTR-010` |
| S16 | Another process's memory read via /proc/<pid>/mem | process injection | T1055.009 | ✅ | `NJ-PTR-001`, `NJ-PTR-002`, `NJ-PTR-003`, `NJ-PTR-010` |
| S17 | Program executed from an anonymous memfd | defense evasion | T1620 | ✅ | `NJ-EXE-002` |
| S18 | /etc/shadow read in a container | credential access | T1003.008 | ✅ | `NJ-CRD-001` |
| S19 | SSH private key copied | credential access | T1552.004 | ✅ | `NJ-CRD-002` |
| S20 | Key appended to authorized_keys | persistence | T1098.004 | ✅ | `NJ-PER-001` |
| S21 | Cron job dropped in /etc/cron.d | persistence | T1053.003 | ✅ | `NJ-PER-002` |
| S22 | /etc/ld.so.preload written | persistence | T1574.006 | ✅ | `NJ-PER-004` |
| S23 | Local account created | persistence | T1136.001 | ✅ | `NJ-PER-006` |
| S24 | Shell history wiped | defense evasion | T1070.003 | ✅ | `NJ-EVA-001` |
| S25 | SUID bit set on a copied binary | privilege escalation | T1548.001 | ✅ | `NJ-EXE-004` |

Sequence (chain) rules that fired during this run: `NJ-ESC-021`, `NJ-MIN-003`, `NJ-PTR-010`, `NJ-RSH-004`. Agent CPU over the whole run: 1.5% of one core; kernel drops: 0.
<!--/SCEN_TABLE-->

### 2. Atomic Red Team

[`eval/atomic.py`](eval/atomic.py) shallow-clones [redcanaryco/atomic-red-team](https://github.com/redcanaryco/atomic-red-team)
(commit recorded in the results) and runs **every Linux `sh`/`bash` atomic test unmodified**, with default arguments.
Each test gets its own fresh container from the victim image. Container start-up, prerequisites and the test's own
cleanup run *outside* the scoring window, so only the test command itself can be credited with an alert. (The first
version shared one container across tests, and a file-deletion test wiped `/root` halfway through, so every later
test failed to start. Per-test containers fix that.) A test is skipped only if it needs the internet (the lab is
offline), acts on the whole machine rather than a container (reboot, disk wipe, kernel module), uses another
executor, or has prerequisites that can't be installed offline. Every skip is listed with its reason in
[`atomic.json`](eval/results/atomic.json).

The Atomic runs also showed real gaps, and ten rules were added over two rounds to close them: decoded payloads piped
into a shell or interpreter, shell escapes through GTFOBins-style programs (including the `sh -c "/bin/sh &"` wrapper
that `awk`'s `system()` leaves behind), raw and packet sockets (with a new kernel hook on `socket()`), transient
systemd timers, `chattr -i`, timestomping, executable paths disguised with whitespace, `rm -rf /`, `find` sweeps for
credential files, and SUID/SGID reconnaissance. `~/.shrc` and `~/.kshrc` were also added to the watched shell
profiles. Each rule detects the *behaviour*, not a particular test's command line, and the false-positive run below
uses the final rule set. Because these rules were written after seeing which tests were missed, the improved number
is not a blind result, so the table also shows the same tests run against the original 49 rules
([`eval/rules-v1/`](eval/rules-v1/)).

<!--ART_SUMMARY-->
Atomic Red Team commit [`a0e3f9bc69fe`](https://github.com/redcanaryco/atomic-red-team/tree/a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6).

| Measure | Result |
| --- | --- |
| Linux sh/bash tests executed | 274 |
| Skipped (with reason) | 157: 88 needs internet, 45 prerequisite not met, 12 acts on the machine, not the container, 6 executor powershell, 6 executor manual |
| Executed tests that raised at least one alert | **111/274 (40.5%)** |
| …of the tests that completed successfully (exit 0) | 89/183 (48.6%) |
| Alert carried the test's own ATT&CK technique | 76/274 (27.7%) |
| Techniques with at least one alerting test | 35/75 (46.7%) |
| Same tests, original 49-rule set ([`eval/rules-v1`](eval/rules-v1/)) | 74/274 (27.0%); techniques 28/75 (37.3%) |
| Kernel ring-buffer drops | 0 |

Per-test results, including the rules that fired for each, are in [`eval/results/atomic.md`](eval/results/atomic.md).
<!--/ART_SUMMARY-->

Atomic Red Team includes many *discovery* tests (`uname`, `ps`, `ifconfig`, reading `/etc/passwd`) that are, by
design, indistinguishable from normal administration. A runtime detector that alerted on those would drown its
users, so a lower rate on that tactic is the intended trade-off. The per-tactic table shows where coverage is strong
and where it is deliberately thin:

<!--ART_TACTIC_TABLE-->
| Tactic | Tests run | Tests with an alert | Rate |
| --- | --- | --- | --- |
| privilege-escalation | 44 | 33 | 75% |
| persistence | 34 | 25 | 74% |
| credential-access | 47 | 31 | 66% |
| initial-access | 5 | 3 | 60% |
| stealth | 47 | 23 | 49% |
| execution | 28 | 13 | 46% |
| defense-impairment | 51 | 19 | 37% |
| command-and-control | 8 | 1 | 12% |
| collection | 9 | 1 | 11% |
| discovery | 47 | 4 | 9% |
| exfiltration | 4 | 0 | 0% |
| impact | 9 | 0 | 0% |
| unmapped | 1 | 1 | 100% |

<sub>Tactics from Atomic Red Team's own `linux-index.csv`; a technique in several tactics counts in each.</sub>
<!--/ART_TACTIC_TABLE-->

### 3. False positives

[`eval/benign.sh`](eval/benign.sh) runs a real mixed workload in a loop: ApacheBench against the web app, `apt-get`
inside fresh containers, a Python virtualenv with `pip install`, building and testing this Go project, a C build with
`make`, git operations, admin commands (`ps`, `ss`, `journalctl`, `systemctl`, `tar`, `find`), container start/exec/stop,
HTTPS downloads and `stress-ng` CPU bursts. Every alert raised during that time counts as a false positive.

The first 30-minute run raised 86 alerts from three sources
([`eval/results/benign-before-fixes/`](eval/results/benign-before-fixes/)). Two were real rule bugs, now fixed and
covered by a test: apt's `dpkg-preconfigure` reads `/etc/shadow` (42 alerts; package-manager lineage is now excluded,
as it already was for other rules), and `dockerd` opens `AF_PACKET` sockets while wiring container networks (23
alerts; now a known raw-socket user). The third source was left alone: the lab's web app shells out to `ping` on every
request, and a web server spawning a shell is exactly what NJ-WEB-001 is for. An application that legitimately does
this needs a local exception, and those alerts are counted below, not hidden. The run below uses the fixed rules.
(The Atomic run above used the rules before these two exclusions. No test there was credited only by an excluded
alert, so its score is unchanged. Recording the demo later exposed two more noisy rules: NJ-MIN-001 matched a pool URL
in the command lines of the shell and `docker` CLI that *launched* a miner, and NJ-MIN-002 treated a shell
connecting to port 4444 as mining. Both now ignore shells and launchers. Neither rule fired in the Atomic or benign
runs, so those numbers are unaffected. The scenario run and the demo use the final rules.)

<!--FP_TABLE-->
| Measure | Result |
| --- | --- |
| Duration | 31 min |
| Kernel events processed | 185,773 |
| Alerts (all counted as false positives) | **18** (35.4/hour) |
| Duplicates suppressed by the dedupe window | 13982 |
| Agent CPU / memory | 1.8% of one core, 45 MB RSS |
| Kernel drops | 0 |

| Rule | Alerts |
| --- | --- |
| `NJ-WEB-001` | 18 |

Each alert is listed with its message in [`eval/results/benign.md`](eval/results/benign.md).
<!--/FP_TABLE-->

### 4. CPU overhead

[`eval/overhead.py`](eval/overhead.py) runs the same `stress-ng` syscall storms with the agent off and on, alternating, five
times each, and compares median throughput. These workloads hit exactly the hooks Nightjar attaches to, at rates far
above a normal server, so they are a worst case. The agent's own CPU use and the in-kernel cost of each eBPF program
(`kernel.bpf_stats_enabled`) are recorded in the same runs.

<!--OVH_TABLE-->
| Workload | ops/s, agent off | ops/s, agent on | Change | Events/s to user space | Agent CPU (1 core) | eBPF cost per call |
| --- | --- | --- | --- | --- | --- | --- |
| exec (execve storm) | 1,028 | 953 | **-7.3%** | 1,719 | 54.7% | 2292.7 ns |
| fork (fork+exit) | 5,191 | 4,886 | **-5.9%** | 9,255 | 15.1% | 2490.3 ns |
| open (open/close) | 109,695 | 97,567 | **-11.1%** | 7 | 2.3% | 480.0 ns |
| sock (TCP connect) | 2,801 | 3,059 | **+9.2%** | 9 | 2.8% | 639.6 ns |

Median of 5 alternating runs × 20 s, 12 vCPUs, kernel 6.6.87.2-microsoft-standard-WSL2. Per-program kernel cost (invocations, average ns) is in [`eval/results/overhead.md`](eval/results/overhead.md). The runs alternate agent off and on, but throughput still varies by several percent between runs (the connect workload came out faster with the agent on), so differences of that size are noise.

**Batched ring-buffer wakeups.** The first overhead run showed every program that emits an event costing over 20 µs, while `on_file_open`, which filters in the kernel and rarely emits, cost 0.7 µs. The difference was the reader wakeup on each `bpf_ringbuf_submit`, an inter-processor interrupt and therefore a VM exit under a hypervisor. Records are now submitted with `BPF_RB_NO_WAKEUP`, the reader is forced awake only once 256 KB is pending, and the agent polls on a 20 ms deadline so a lone event is still delivered promptly. Same machine, same method ([before](eval/results/overhead-before-batching/overhead.md)):

| Program | Before | After | Speed-up |
| --- | --- | --- | --- |
| `handle_fork` | 21,435 ns | 3,074 ns | 7.0× |
| `handle_exit` | 22,420 ns | 3,275 ns | 6.8× |
| `handle_exec` | 24,080 ns | 12,586 ns | 1.9× |
| `exit_connect` | 14,268 ns | 3,841 ns | 3.7× |
| `on_file_open` | 701 ns | 647 ns | 1.1× |

| Workload | Agent CPU before | Agent CPU after | Throughput change before | Throughput change after |
| --- | --- | --- | --- | --- |
| exec (execve storm) | 62.3% | 54.7% | -2.8% | -7.3% |
| fork (fork+exit) | 73.8% | 15.1% | -13.5% | -5.9% |
| open (open/close) | 1.6% | 2.3% | -17.7% | -11.1% |
| sock (TCP connect) | 1.8% | 2.8% | -0.2% | +9.2% |
<!--/OVH_TABLE-->

## Live demo

```bash
make lab-up      # build and start the test lab
make demo        # agent + nine live attacks, alerts as they happen
make record      # same, recorded with asciinema and rendered to docs/img/demo.gif
```

The GIF at the top of this page is that recording. It is rendered from the real terminal output
([`demo/nightjar-demo.cast`](demo/nightjar-demo.cast), playable with `asciinema play`) by
[`demo/cast2gif.py`](demo/cast2gif.py).

Stills from the same recording:

| | |
| --- | --- |
| <img src="docs/img/demo-01.png" alt="Command injection, web-server shell and reverse-shell chain" width="100%"> | <img src="docs/img/demo-02.png" alt="Reverse shells and a mount-then-chroot escape" width="100%"> |
| **1–2.** Command injection in the PHP app: the web server spawns a shell, then a `/dev/tcp` reverse shell, linked into one `connect → dup2 → exec` chain alert | **3–4.** A Python reverse shell in a container, then `mount` followed by `chroot` in a container, linked into an escape chain |
| <img src="docs/img/demo-03.png" alt="Docker socket escape and a renamed crypto-miner" width="100%"> | <img src="docs/img/demo-04.png" alt="ptrace injection, memfd execution, credential access and persistence" width="100%"> |
| **5–6.** The Docker socket used from inside a container, and a renamed miner dropped in `/tmp` that talks to a pool port | **7–9.** `ptrace` attach + `POKEDATA` into another process (chain), fileless execution from a memfd, `/etc/shadow`, `authorized_keys` and `cron.d` |

## Desktop console (Windows .exe)

eBPF runs only inside a Linux kernel, so the detector itself cannot be a native Windows program. `nightjar-console`
([`cmd/nightjar-console`](cmd/nightjar-console)) is a desktop front end: on Windows it starts the **real agent inside
the WSL2 lab** through `wsl.exe` and streams its JSON alerts into an app window. On Linux the same program runs the
agent directly.

<img src="docs/img/console-live.jpg" alt="Nightjar Console: live alerts with an expanded reverse-shell chain" width="100%">

- **Live alerts:** the alert feed as the kernel reports it. Filter by severity or text, and click an alert to see the
  process, lineage, container, ATT&CK techniques and, for chain rules, every linked step. Live event count, agent
  CPU, kernel drops and alerts per rule appear alongside.
- **Attack lab:** one click starts the Docker lab, and each of the 25 scenarios from
  [`eval/scenarios.yaml`](eval/scenarios.yaml) can be run on its own or all in order. A scenario is scored detected
  when one of its expected rules fires, the same rule the evaluation uses.
- **Evaluation results:** the recorded runs from [`eval/results/`](eval/results/) (scenarios, Atomic Red Team with the
  original-rules comparison, false positives, CPU overhead and the wakeup-batching comparison), read from the
  result files.

<img src="docs/img/console-lab.jpg" alt="Nightjar Console: the attack lab after running all 25 scenarios" width="100%">

<sub>Both screenshots are from the Windows build: the agent running in WSL2, then "Run all" detecting 25/25.</sub>

```bash
make console        # dist/nightjar-console.exe (Windows) and dist/nightjar-console-linux-amd64
```

Download `nightjar-console.exe` from the [latest release](https://github.com/Funkevi/nightjar/releases/latest) (CI also builds it on
every push, as the `nightjar-console` artifact). Double-click the `.exe`: it
opens in an Edge app window (or the default browser), and closing the window stops the agent. It expects the WSL
distro set up by [`lab/setup-wsl.sh`](lab/setup-wsl.sh). Use `-distro NAME -repo /path/in/linux` for a different
distro or checkout. The dashboard is served only on 127.0.0.1, and every API call must carry a random per-session
token, so other web pages cannot drive it.

## Deploying

- **Single host:** run the binary under systemd as root.
- **Container:** `docker build -f deploy/Dockerfile -t nightjar .`, then run it with `--pid=host`, the BPF
  capabilities and `/sys/fs/cgroup` mounted read-only (see [`deploy/`](deploy/)).
- **Kubernetes:** [`deploy/kubernetes/daemonset.yaml`](deploy/kubernetes/daemonset.yaml) runs one agent per node with
  `hostPID`, alerts on stdout as JSON lines for any log shipper.

**What was tested.** The container image was built (23 MB, distroless) and run on the lab host with only the
capabilities above, no `--privileged`:

```bash
docker run -d --name nightjar --pid=host \
  --cap-drop ALL --cap-add BPF --cap-add PERFMON --cap-add SYS_RESOURCE --cap-add SYS_ADMIN --cap-add SYS_PTRACE \
  -v /sys/kernel:/sys/kernel:ro -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  nightjar:latest -min-severity medium
```

It attached all 28 probes and alerted on an `/etc/shadow` read inside the `nj-victim` container (with the container
name resolved through the mounted Docker socket) and on one on the host. The Kubernetes DaemonSet uses the same
image, capabilities and mounts, but it **has not been run on a cluster**. Mount the runtime socket as well if you want
container names on Docker nodes.

## Limitations

- x86-64 only for now (the syscall-number tracepoints and `bpf2go` target). arm64 needs a second generate target.
- The LSM list on the test kernel was empty, so file access uses `fentry/security_file_open` rather than an LSM hook.
  Nightjar observes and alerts; it does not block.
- Container *names* come from the Docker API. On containerd/CRI-O nodes alerts carry the container id and pod UID but
  not the name.
- Results were measured on WSL2's Microsoft kernel (6.6). The code uses only CO-RE and BTF and has no WSL-specific
  logic beyond working correctly in a nested PID namespace, but other kernels were not benchmarked.
- Rules on discovery-style activity are intentionally sparse, as explained under [Atomic Red Team](#2-atomic-red-team).

## Repository layout

```text
bpf/                 eBPF programs (CO-RE C) and shared structs
internal/sensor/     loader, attach logic, ring-buffer decoding (bpf2go output checked in)
internal/proctree/   process tree with lineage
internal/container/  cgroup id → container/pod resolution
internal/cpumon/     sustained-CPU sampler
internal/rules/      rule spec, expr compilation, sequence engine, tests
internal/output/     console and JSONL writers
cmd/nightjar/        CLI
cmd/nightjar-console/ desktop console (Windows exe driving WSL2, or Linux); dashboard in ui/
rules/               default rule set (59 rules)
lab/                 docker-compose test lab, WSL setup, smoke test
eval/                scenario, Atomic Red Team, false-positive and overhead harnesses + results
demo/                live demo, recorder, cast → GIF renderer
deploy/              container image and Kubernetes DaemonSet
docs/img/            architecture diagram, demo GIF and stills
```

## License

The Go agent, rules and tooling are MIT licensed (see [LICENSE](LICENSE)). The eBPF program in `bpf/` is dual
licensed GPL-2.0-only OR BSD-2-Clause, as the kernel requires for the GPL-only helpers it uses.
