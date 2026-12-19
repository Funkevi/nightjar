#!/usr/bin/env python3
"""CPU overhead: run identical syscall-heavy workloads with and without the
agent (alternating, REPS times each) and compare throughput. While the agent
runs, also record its own CPU use and the kernel-side cost of every eBPF
program (bpf_stats: run_time_ns / run_cnt).

  sudo python3 eval/overhead.py            # REPS=5 SECONDS=20 by default
"""
import json
import os
import re
import signal
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "eval" / "results"
REPS = int(os.environ.get("REPS", "5"))
SECS = int(os.environ.get("SECONDS_PER_RUN", "20"))

# stress-ng stressors that hammer exactly the hooks Nightjar attaches to.
WORKLOADS = {
    "exec (execve storm)": ["--exec", "4", "--exec-max", "64"],
    "fork (fork+exit)": ["--fork", "4"],
    "open (open/close)": ["--open", "4"],
    "sock (TCP connect)": ["--sock", "2"],
}


def stress(args):
    # stress-ng refuses its exec stressor as root, so every workload runs as nobody.
    # It prints metrics to stdout on recent versions and stderr on older ones.
    r = subprocess.run(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
                        "stress-ng", *args, "--timeout", f"{SECS}s", "--metrics-brief"],
                       capture_output=True, text=True, cwd="/tmp")
    out = r.stdout + r.stderr
    # "stress-ng: info: [pid] stressor  bogo ops real time usr time sys time  bogo ops/s ..."
    for line in out.splitlines():
        m = re.search(r"\]\s+(\w[\w-]*)\s+(\d+)\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)", line)
        if m and m.group(1) != "stressor":
            return float(m.group(6))  # bogo ops/s (real time)
    raise RuntimeError("could not parse stress-ng output:\n" + out[-800:])


def prog_ids():
    r = subprocess.run(["bpftool", "-j", "prog", "show"], capture_output=True, text=True)
    return {j["id"] for j in json.loads(r.stdout or "[]")}


def bpf_progs(ids):
    out = {}
    for pid in ids:
        r = subprocess.run(["bpftool", "-j", "prog", "show", "id", str(pid)], capture_output=True, text=True)
        if r.returncode == 0:
            j = json.loads(r.stdout)
            out[j.get("name", str(pid))] = (j.get("run_time_ns", 0), j.get("run_cnt", 0))
    return out


def start_agent(stats):
    ready = Path("/tmp/nightjar-overhead.ready")
    ready.unlink(missing_ok=True)
    p = subprocess.Popen([str(ROOT / "bin" / "nightjar"), "run", "-rules", str(ROOT / "rules"),
                          "-alerts", "/dev/null", "-stats", str(stats), "-ready-file", str(ready), "-quiet"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    while not ready.exists():
        if p.poll() is not None:
            sys.exit("agent failed to start")
        time.sleep(0.05)
    time.sleep(1)
    return p


def main():
    if os.geteuid() != 0:
        sys.exit("run as root")
    subprocess.run(["sysctl", "-qw", "kernel.bpf_stats_enabled=1"])
    if not os.path.ismount("/sys/fs/bpf"):
        subprocess.run(["mount", "-t", "bpf", "bpf", "/sys/fs/bpf"])
    RESULTS.mkdir(parents=True, exist_ok=True)
    res = {w: {"off": [], "on": []} for w in WORKLOADS}
    agent_runs = []
    for rep in range(REPS):
        for name, args in WORKLOADS.items():
            res[name]["off"].append(stress(args))
            stats = RESULTS / "overhead-stats.json"
            pre = prog_ids()
            p = start_agent(stats)
            # bpftool here cannot map programs to their owning pid, so the
            # agent's programs are the ones that appeared when it started.
            ours = sorted(prog_ids() - pre)
            before = bpf_progs(ours)
            res[name]["on"].append(stress(args))
            after = bpf_progs(ours)
            p.send_signal(signal.SIGINT)
            p.wait(timeout=30)
            s = json.loads(stats.read_text())
            kern = {k: (after[k][0] - before.get(k, (0, 0))[0], after[k][1] - before.get(k, (0, 0))[1]) for k in after}
            agent_runs.append({"workload": name, "rep": rep, "agent_cpu_pct": s["agent_cpu_percent_of_one_core"],
                               "events": s["events_total"], "seconds": s["seconds"],
                               "kernel_drops": s["kernel_dropped"], "bpf": kern})
            print(f"rep {rep + 1}/{REPS} {name:<22} off={res[name]['off'][-1]:>11,.0f} on={res[name]['on'][-1]:>11,.0f} "
                  f"agent={s['agent_cpu_percent_of_one_core']:.1f}% events/s={s['events_total'] / s['seconds']:,.0f}",
                  flush=True)

    rows = []
    for name in WORKLOADS:
        off, on = statistics.median(res[name]["off"]), statistics.median(res[name]["on"])
        runs = [r for r in agent_runs if r["workload"] == name]
        evs = statistics.median(r["events"] / r["seconds"] for r in runs)
        cpu = statistics.median(r["agent_cpu_pct"] for r in runs)
        kt = sum(sum(v[0] for v in r["bpf"].values()) for r in runs)
        kc = sum(sum(v[1] for v in r["bpf"].values()) for r in runs)
        rows.append({"workload": name, "ops_s_without": off, "ops_s_with": on,
                     "throughput_change_pct": round(100 * (on - off) / off, 2),
                     "events_per_s": round(evs), "agent_cpu_pct_one_core": round(cpu, 2),
                     "bpf_ns_per_invocation": round(kt / kc, 1) if kc else None,
                     "kernel_drops": sum(r["kernel_drops"] for r in runs)})
    per_prog = {}
    for r in agent_runs:
        for k, (t, c) in r["bpf"].items():
            a = per_prog.setdefault(k, [0, 0])
            a[0] += t
            a[1] += c
    progs = sorted(({"program": k, "invocations": c, "avg_ns": round(t / c, 1)} for k, (t, c) in per_prog.items() if c),
                   key=lambda x: -x["invocations"])
    cpus = os.cpu_count()
    out = {"reps": REPS, "seconds_per_run": SECS, "cpus": cpus, "kernel": os.uname().release,
           "workloads": rows, "programs": progs, "raw": res, "agent_runs": agent_runs}
    (RESULTS / "overhead.json").write_text(json.dumps(out, indent=2))

    md = [f"# CPU overhead\n", f"Median of {REPS} alternating runs x {SECS}s per workload, kernel {os.uname().release}, "
          f"{cpus} CPUs. stress-ng throughput with the agent off vs on; the agent's own CPU use is % of one core.\n",
          "| Workload | ops/s without | ops/s with | Change | Events/s | Agent CPU | eBPF ns/call | Drops |",
          "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for r in rows:
        md.append(f"| {r['workload']} | {r['ops_s_without']:,.0f} | {r['ops_s_with']:,.0f} | {r['throughput_change_pct']:+.1f}% | "
                  f"{r['events_per_s']:,} | {r['agent_cpu_pct_one_core']:.1f}% | {r['bpf_ns_per_invocation']} | {r['kernel_drops']} |")
    md += ["\n## Per-program kernel cost (all runs)\n", "| Program | Invocations | Avg ns |", "| --- | --- | --- |"]
    md += [f"| {p['program']} | {p['invocations']:,} | {p['avg_ns']} |" for p in progs]
    (RESULTS / "overhead.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    main()
