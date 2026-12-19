"""Atomic Red Team suite for run_eval.py.

Uses the real, unmodified Linux atomics from
https://github.com/redcanaryco/atomic-red-team (shallow sparse clone of
atomics/, pinned commit recorded in the report). Each sh/bash test runs inside
the lab victim container with its default input arguments, followed by its
own cleanup command.

Skipped (and listed as skipped, with the reason):
  - tests that need elevation the container can't give or a non-sh executo
  - tests that fetch anything from the internet (the lab stays offline)
  - tests whose prerequisites are missing and can't be installed offline
  - tests that act on the machine rather than the container (shutdown,
    reboot, wiping disks, kernel module loads, killing the host's services)
"""
import json
import os
import re
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
# Lives on the Linux filesystem: some atomics paths don't survive a Windows-backed mount.
CACHE = Path(os.environ.get("ATOMIC_CACHE", "/var/cache/nightjar/atomic-red-team"))
REPO = "https://github.com/redcanaryco/atomic-red-team.git"
CONTAINER = "nj-atomic"         # per-test container (see attach)
IMAGE = "nightjar-lab-victim"

NETWORK = re.compile(r"https?://|ftp://|\bgit clone\b|\bpip3? install\b|\bapt(-get)? install\b|\byum\b|\bdnf\b", re.I)
MACHINE_LEVEL = re.compile(
    r"\b(shutdown|reboot|halt|poweroff|init [06]|systemctl (reboot|poweroff|halt)|insmod|modprobe|rmmod"
    r"|mkfs|wipefs|shred\s+/dev|dd\s+[^\n]*of=/dev/(sd|nvme|vd|xvd)|swapoff|echo [bo] > /proc/sysrq)", re.I)


def fetch():
    if not (CACHE / ".git").exists():
        CACHE.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "clone", "--depth", "1", "--filter=blob:none", "--sparse", REPO, str(CACHE)], check=True)
        subprocess.run(["git", "-C", str(CACHE), "sparse-checkout", "set", "atomics"], check=True)
    return subprocess.run(["git", "-C", str(CACHE), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()


def substitute(cmd, args):
    for k, v in args.items():
        cmd = cmd.replace("#{" + k + "}", str(v.get("default", "")))
    return cmd.replace("PathToAtomicsFolder", "/opt/atomics").replace("$PathToAtomicsFolder", "/opt/atomics")


def dexec(cmd, timeout=30):
    try:
        r = subprocess.run(["docker", "exec", CONTAINER, "bash", "-c", cmd], capture_output=True, text=True, timeout=timeout)
        return r.returncode
    except subprocess.TimeoutExpired:
        return 124


SKIPPED = []
COMMIT = ""


def build_cases():
    global COMMIT
    COMMIT = fetch()
    cases = []
    for f in sorted((CACHE / "atomics").glob("T*/T*.yaml")):
        doc = yaml.safe_load(f.read_text(encoding="utf-8"))
        tech, tname = doc["attack_technique"], doc.get("display_name", "")
        for i, t in enumerate(doc.get("atomic_tests", []), 1):
            if "linux" not in t.get("supported_platforms", []):
                continue
            ex = t.get("executor", {})
            tid = f"{tech}-{i}"
            meta = {"id": tid, "technique": tech, "technique_name": tname, "name": t["name"]}
            if ex.get("name") not in ("sh", "bash"):
                SKIPPED.append({**meta, "reason": f"executor {ex.get('name')}"})
                continue
            args = t.get("input_arguments") or {}
            cmd = substitute(ex.get("command") or "", args)
            cleanup = substitute(ex.get("cleanup_command") or "", args)
            deps = [(substitute(d.get("prereq_command", ""), args), substitute(d.get("get_prereq_command", ""), args))
                    for d in t.get("dependencies") or []]
            text = cmd + "\n" + "\n".join(g for _, g in deps)
            if NETWORK.search(text):
                SKIPPED.append({**meta, "reason": "needs internet"})
                continue
            if MACHINE_LEVEL.search(cmd):
                SKIPPED.append({**meta, "reason": "acts on the machine, not the container"})
                continue
            if not cmd.strip():
                SKIPPED.append({**meta, "reason": "empty command"})
                continue
            cases.append({**meta, "cmd": cmd, "cleanup": cleanup, "deps": deps, "settle": 2, "timeout": 60})
    for c in cases:
        attach(c)
    return cases


def shquote(s):
    return "'" + s.replace("'", "'\"'\"'") + "'"




def attach(c):
    """Each test gets a fresh container from the victim image (on the lab
    network, atomics mounted read-only). Start-up, prerequisites, cleanup and
    removal happen in setup/teardown, outside the scoring window; the window
    covers only the test command itself, and its exit code is the test's."""
    def setup():
        subprocess.run(["docker", "rm", "-f", CONTAINER], capture_output=True)
        r = subprocess.run(["docker", "run", "-d", "--name", CONTAINER, "--hostname", "victim", "--memory", "512m",
                            "--network", "nightjar-lab_lab", "-v", f"{CACHE / 'atomics'}:/opt/atomics:ro",
                            IMAGE, "sleep", "infinity"], capture_output=True, text=True)
        if r.returncode != 0:
            return "container failed to start: " + r.stderr.strip()[-120:]
        for pre, get in c["deps"]:
            if pre and dexec(pre) != 0:
                if get and not NETWORK.search(get):
                    dexec(get, timeout=90)
                if dexec(pre) != 0:
                    return "prerequisite not met"
        return None

    def teardown():
        if c["cleanup"].strip():
            dexec(c["cleanup"], timeout=30)
        subprocess.run(["docker", "rm", "-f", CONTAINER], capture_output=True)
        drop_caches()

    c["setup"], c["teardown"] = setup, teardown
    c["run"] = f"docker exec {CONTAINER} bash -c {shquote(c['cmd'])}"


def prepare():
    subprocess.run(["docker", "compose", "-f", str(ROOT / "lab" / "docker-compose.yml"), "up", "-d", "--wait"],
                   check=True, capture_output=True)


def cleanup(cases):
    for c in cases:  # setup/teardown closures don't serialise
        c.pop("deps", None)
        if c.get("skipped"):
            SKIPPED.append({k: c[k] for k in ("id", "technique", "technique_name", "name")} | {"reason": c["skipped"]})
    cases[:] = [c for c in cases if not c.get("skipped")]
def report(cases, stats, results):
    ran = [c for c in cases if c["exit_code"] != "timeout"]
    by_tech = defaultdict(list)
    for c in ran:
        by_tech[c["technique"]].append(c)
    det_any = sum(c["any_alert"] for c in ran)
    det_tech = sum(c["technique_match"] for c in ran)
    tech_det = sum(any(c["any_alert"] for c in cs) for cs in by_tech.values())
    summary = {
        "suite": "atomic-red-team", "commit": COMMIT,
        "tests_executed": len(ran), "tests_skipped": len(SKIPPED),
        "skip_reasons": Counter(s["reason"] for s in SKIPPED),
        "tests_with_alert": det_any, "tests_with_alert_rate": round(det_any / max(len(ran), 1), 4),
        "tests_with_matching_technique": det_tech,
        "techniques_executed": len(by_tech), "techniques_with_alert": tech_det,
        "kernel_drops": stats["kernel_dropped"],
    }
    (results / "atomic.json").write_text(json.dumps(
        {"summary": summary, "cases": cases, "skipped": SKIPPED, "agent_stats": stats}, indent=2, default=str))

    md = [f"# Atomic Red Team (commit `{COMMIT[:12]}`)\n",
          f"Executed {len(ran)} Linux tests across {len(by_tech)} techniques; skipped {len(SKIPPED)} "
          f"({', '.join(f'{v} {k}' for k, v in summary['skip_reasons'].items())}).\n",
          f"- Tests that raised at least one alert: **{det_any}/{len(ran)} ({100 * det_any / max(len(ran), 1):.1f}%)**",
          f"- Tests whose alert carried the same ATT&CK technique: {det_tech}/{len(ran)}",
          f"- Techniques with at least one alerting test: {tech_det}/{len(by_tech)}",
          f"- Kernel ring-buffer drops: {stats['kernel_dropped']}\n",
          "| Test | Technique | Name | Exit | Alerted | Rules |", "| --- | --- | --- | --- | --- | --- |"]
    for c in sorted(ran, key=lambda c: c["id"]):
        md.append(f"| {c['id']} | {c['technique_name']} | {c['name'].replace('|', '/')} | {c['exit_code']} | "
                  f"{'yes' if c['any_alert'] else 'no'} | {', '.join(c['fired']) or '-'} |")
    (results / "atomic.md").write_text("\n".join(md) + "\n")
    print("\n".join(md[:7]))


def drop_caches():
    """Hand page cache back between tests. On WSL2 the VM only returns memory
    to Windows once the guest frees it, and a long run can otherwise starve
    the host."""
    try:
        with open("/proc/sys/vm/drop_caches", "w") as f:
            f.write("1")
    except OSError:
        pass
