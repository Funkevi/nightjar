#!/usr/bin/env python3
"""Run a suite against a live Nightjar agent and score it.

  sudo python3 eval/run_eval.py scenarios        # lab scenarios (eval/scenarios.yaml)
  sudo python3 eval/run_eval.py atomic           # Atomic Red Team tests (eval/atomic.py builds the list)

Starts the agent, runs each case for real, records its time window, stops
the agent, and matches alerts to cases by time window. Results go to
eval/results/<suite>.json and eval/results/<suite>.md.
"""
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
RESULTS = Path(os.environ.get("NJ_RESULTS", ROOT / "eval" / "results"))
RULES = Path(os.environ.get("NJ_RULES", ROOT / "rules"))
AGENT = ROOT / "bin" / "nightjar"


def lab_up():
    subprocess.run(["docker", "compose", "-f", str(ROOT / "lab" / "docker-compose.yml"), "up", "-d", "--wait"],
                   check=True, capture_output=True)
    # Wait until the web app answers and the lab network passes traffic
    # (right after containers are (re)created, connects can time out).
    for _ in range(300):
        web = subprocess.run(["curl", "-sf", "-o", "/dev/null", "http://127.0.0.1:8080/?host=127.0.0.1"]).returncode
        net = subprocess.run(["docker", "exec", "nj-victim", "nc", "-z", "-w", "1", "listener", "8000"]).returncode
        if web == 0 and net == 0:
            return
        time.sleep(0.5)
    sys.exit("lab did not become reachable")


def start_agent(tag):
    lab_up()
    RESULTS.mkdir(parents=True, exist_ok=True)
    alerts = RESULTS / f"{tag}-alerts.jsonl"
    stats = RESULTS / f"{tag}-stats.json"
    ready = Path(f"/tmp/nightjar-{tag}.ready")
    for p in (alerts, stats, ready):
        p.unlink(missing_ok=True)
    log = open(RESULTS / f"{tag}-agent.log", "w")
    proc = subprocess.Popen(
        [str(AGENT), "run", "-rules", str(RULES), "-alerts", str(alerts),
         "-stats", str(stats), "-ready-file", str(ready), "-quiet"],
        stdout=log, stderr=log)
    for _ in range(200):
        if ready.exists():
            break
        if proc.poll() is not None:
            sys.exit(f"agent exited early, see {log.name}")
        time.sleep(0.05)
    time.sleep(1.0)  # let the ring buffer and proc table settle
    return proc, alerts, stats


def stop_agent(proc):
    proc.send_signal(signal.SIGINT)
    proc.wait(timeout=30)


def load_alerts(path):
    out = []
    if path.exists():
        for line in path.read_text().splitlines():
            a = json.loads(line)
            # "2026-12-18T12:26:42.393123456Z" -> epoch seconds
            ts = a["time"]
            base, frac = ts.rstrip("Z").split(".") if "." in ts else (ts.rstrip("Z"), "0")
            a["_t"] = time.mktime(time.strptime(base, "%Y-%m-%dT%H:%M:%S")) - time.timezone + float("0." + frac)
            out.append(a)
    return out


def run_cases(cases, timeout_default=90):
    """Run each case inside its own scoring window [t0, t2].

    Optional callables c["setup"] / c["teardown"] run outside the window, so
    whatever they do (starting a fresh container, installing prerequisites,
    cleanup) can never be credited as a detection. setup returning a string
    marks the case skipped with that reason.
    """
    for c in cases:
        if "setup" in c:
            why = c.pop("setup")()
            if why:
                c["skipped"] = why
                c.pop("teardown", lambda: None)()
                print(f"  skip {c['id']:<10} {why}", flush=True)
                continue
            time.sleep(c.get("quiet", 1.5))  # let start-up events drain before the window opens
        t0 = time.time()
        try:
            r = subprocess.run(["bash", "-c", c["run"]], capture_output=True, text=True,
                               timeout=c.get("timeout", timeout_default))
            c["exit_code"] = r.returncode
            c["stderr_tail"] = r.stderr[-300:]
        except subprocess.TimeoutExpired:
            c["exit_code"] = "timeout"
        c["t0"], c["t1"] = t0, time.time()
        time.sleep(c.get("settle", 2))
        c["t2"] = time.time()
        if "teardown" in c:
            c.pop("teardown")()
        print(f"  ran {c['id']:<10} exit={c['exit_code']!s:<7} {c['name'][:70]}", flush=True)


def score(cases, alerts):
    for c in cases:
        if c.get("skipped"):
            continue
        window = [a for a in alerts if c["t0"] - 0.2 <= a["_t"] <= c["t2"]]
        fired = sorted({a["rule_id"] for a in window})
        c["fired"] = fired
        exp = set(c.get("expect", []))
        c["detected_expected"] = bool(exp & set(fired)) if exp else None
        c["any_alert"] = bool(fired)
        mitre = set()
        for a in window:
            mitre.update(a.get("mitre") or [])
        c["mitre_fired"] = sorted(mitre)
        tech = c.get("technique") or ""
        c["technique_match"] = bool(tech) and any(m == tech or m.split(".")[0] == tech.split(".")[0] for m in mitre)
    return cases


def md_table(rows, cols):
    head = "| " + " | ".join(h for h, _ in cols) + " |\n| " + " | ".join("---" for _ in cols) + " |\n"
    return head + "".join("| " + " | ".join(str(f(r)) for _, f in cols) + " |\n" for r in rows)


def suite_scenarios():
    spec = yaml.safe_load((ROOT / "eval" / "scenarios.yaml").read_text())
    cases = spec["scenarios"]
    proc, alerts_path, stats_path = start_agent("scenarios")
    try:
        run_cases(cases)
    finally:
        stop_agent(proc)
    cases = score(cases, load_alerts(alerts_path))
    stats = json.loads(stats_path.read_text())
    det = sum(1 for c in cases if c["detected_expected"])
    summary = {"suite": "scenarios", "cases": len(cases), "detected": det,
               "detection_rate": round(det / len(cases), 4),
               "kernel_drops": stats["kernel_dropped"], "agent_cpu_percent": stats["agent_cpu_percent_of_one_core"]}
    out = {"summary": summary, "cases": cases, "agent_stats": stats}
    (RESULTS / "scenarios.json").write_text(json.dumps(out, indent=2, default=str))
    md = f"# Lab scenarios\n\nDetected {det}/{len(cases)} ({100 * det / len(cases):.1f}%). " \
         f"Kernel drops: {stats['kernel_dropped']}.\n\n"
    md += md_table(cases, [
        ("ID", lambda c: c["id"]), ("Scenario", lambda c: c["name"]), ("Category", lambda c: c["category"]),
        ("Detected", lambda c: "yes" if c["detected_expected"] else "**no**"),
        ("Rules fired", lambda c: ", ".join(c["fired"]) or "-")])
    (RESULTS / "scenarios.md").write_text(md)
    print(md)


def suite_atomic():
    sys.path.insert(0, str(ROOT / "eval"))
    import atomic
    cases = atomic.build_cases()
    lab_up()
    atomic.prepare()
    print(f"atomic: {len(cases)} candidate tests, {len(atomic.SKIPPED)} skipped up front", flush=True)
    proc, alerts_path, stats_path = start_agent("atomic")
    try:
        run_cases(cases, timeout_default=60)
        atomic.cleanup(cases)
    finally:
        stop_agent(proc)
    cases = score(cases, load_alerts(alerts_path))
    stats = json.loads(stats_path.read_text())
    atomic.report(cases, stats, RESULTS)


def suite_benign():
    """False positives: every alert raised during the real benign workload counts as one."""
    dur = int(os.environ.get("DURATION", "1800"))
    proc, alerts_path, stats_path = start_agent("benign")
    t0 = time.time()
    try:
        subprocess.run(["bash", str(ROOT / "eval" / "benign.sh")], env={**os.environ, "DURATION": str(dur)},
                       stdout=open(RESULTS / "benign-workload.log", "w"), stderr=subprocess.STDOUT)
    finally:
        stop_agent(proc)
    hours = (time.time() - t0) / 3600
    alerts = load_alerts(alerts_path)
    stats = json.loads(stats_path.read_text())
    by_rule = {}
    for a in alerts:
        by_rule.setdefault(a["rule_id"], []).append(a)
    summary = {"suite": "benign", "hours": round(hours, 3), "events": stats["events_total"],
               "alerts": len(alerts), "alerts_per_hour": round(len(alerts) / hours, 2),
               "suppressed_duplicates": sum((stats["suppressed"] or {}).values()), "kernel_drops": stats["kernel_dropped"],
               "by_rule": {k: len(v) for k, v in sorted(by_rule.items())}}
    (RESULTS / "benign.json").write_text(json.dumps({"summary": summary, "agent_stats": stats}, indent=2))
    md = [f"# False positives on a real benign workload\n",
          f"{hours * 60:.1f} minutes of web traffic, package installs, builds, git, admin commands and "
          f"container churn ({stats['events_total']:,} kernel events).\n",
          f"**{len(alerts)} alerts = {len(alerts) / hours:.1f} per hour** "
          f"(after deduplication; {summary["suppressed_duplicates"]} duplicates suppressed). Kernel drops: {stats['kernel_dropped']}.\n",
          "| Rule | Alerts | Example |", "| --- | --- | --- |"]
    for k, v in sorted(by_rule.items(), key=lambda kv: -len(kv[1])):
        md.append(f"| {k} | {len(v)} | {v[0]['message'][:110].replace('|', '/')} |")
    (RESULTS / "benign.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("run as root")
    which = sys.argv[1] if len(sys.argv) > 1 else "scenarios"
    {"scenarios": suite_scenarios, "atomic": suite_atomic, "benign": suite_benign}[which]()
