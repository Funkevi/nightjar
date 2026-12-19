#!/usr/bin/env python3
"""Fill the README's result sections from eval/results/*.json.

Every number in the README's results comes from here, so re-running an
evaluation and then this script keeps the two in step. Sections are marked in
README.md as <!--NAME-->...<!--/NAME--> (or @@NAME@@ before the first run).

  python3 eval/report.py [--atomic-index /var/cache/nightjar/atomic-red-team/atomics/Indexes/Indexes-CSV/linux-index.csv]
"""
import argparse
import csv
import json
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "eval" / "results"


def load(name):
    p = RES / name
    return json.loads(p.read_text()) if p.exists() else None


def pct(a, b):
    return f"{a}/{b} ({100 * a / b:.1f}%)" if b else "n/a"


def table(head, rows):
    out = ["| " + " | ".join(head) + " |", "| " + " | ".join("---" for _ in head) + " |"]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def esc(s):
    return str(s).replace("|", "\\|")


def build(index_csv):
    v = {}
    scen, art, fp, ovh = load("scenarios.json"), load("atomic.json"), load("benign.json"), load("overhead.json")
    drops = 0

    if ovh:
        v["KERNEL"] = ovh["kernel"]
    if scen:
        s = scen["summary"]
        v["SCEN"] = pct(s["detected"], s["cases"])
        drops += s["kernel_drops"]
        v["SCEN_TABLE"] = table(
            ["#", "Scenario", "Category", "ATT&CK", "Detected", "Rules that fired"],
            [[c["id"], esc(c["name"]), c["category"], ", ".join(c.get("mitre", [])),
              "✅" if c["detected_expected"] else "❌", ", ".join(f"`{r}`" for r in c["fired"]) or "-"]
             for c in scen["cases"]])
        chain_rules = {"NJ-RSH-004", "NJ-ESC-020", "NJ-ESC-021", "NJ-MIN-003", "NJ-PTR-010"}
        chains = sorted({r for c in scen["cases"] for r in c["fired"] if r in chain_rules})
        v["SCEN_TABLE"] += (f"\n\nSequence (chain) rules that fired during this run: "
                            f"{', '.join(f'`{r}`' for r in chains) or 'none'}. "
                            f"Agent CPU over the whole run: {scen['agent_stats']['agent_cpu_percent_of_one_core']:.1f}% of one core; "
                            f"kernel drops: {s['kernel_drops']}.")

    if art:
        s = art["summary"]
        ran = [c for c in art["cases"] if c.get("exit_code") != "timeout"]
        drops += s["kernel_drops"]
        v["ART"] = pct(s["tests_with_alert"], s["tests_executed"])
        v["ART_TECH"] = pct(s["techniques_with_alert"], s["techniques_executed"])
        reasons = ", ".join(f"{n} {r}" for r, n in sorted(s["skip_reasons"].items(), key=lambda kv: -kv[1]))
        ok = [c for c in ran if c["exit_code"] == 0]
        ok_alert = sum(c["any_alert"] for c in ok)
        v1 = load("rules-v1/atomic.json")
        v1_row = []
        if v1:
            s1 = v1["summary"]
            v1_row = [["Same tests, original 49-rule set ([`eval/rules-v1`](eval/rules-v1/))",
                       f"{pct(s1['tests_with_alert'], s1['tests_executed'])}; techniques "
                       f"{pct(s1['techniques_with_alert'], s1['techniques_executed'])}"]]
        v["ART_SUMMARY"] = "\n".join([
            f"Atomic Red Team commit [`{s['commit'][:12]}`](https://github.com/redcanaryco/atomic-red-team/tree/{s['commit']}).",
            "",
            table(["Measure", "Result"], [
                ["Linux sh/bash tests executed", s["tests_executed"]],
                ["Skipped (with reason)", f"{s['tests_skipped']}: {reasons}"],
                ["Executed tests that raised at least one alert", f"**{pct(s['tests_with_alert'], s['tests_executed'])}**"],
                ["…of the tests that completed successfully (exit 0)", pct(ok_alert, len(ok))],
                ["Alert carried the test's own ATT&CK technique", pct(s["tests_with_matching_technique"], s["tests_executed"])],
                ["Techniques with at least one alerting test", pct(s["techniques_with_alert"], s["techniques_executed"])],
                *v1_row,
                ["Kernel ring-buffer drops", s["kernel_drops"]],
            ]),
            "",
            "Per-test results, including the rules that fired for each, are in "
            "[`eval/results/atomic.md`](eval/results/atomic.md).",
        ])
        tactics = defaultdict(set)
        if index_csv and Path(index_csv).exists():
            with open(index_csv, newline="", encoding="utf-8") as f:
                for row in csv.DictReader(f):
                    tactics[row["Technique #"]].add(row["Tactic"])
        by_tactic = defaultdict(lambda: [0, 0])
        for c in ran:
            for t in tactics.get(c["technique"], {"unmapped"}):
                by_tactic[t][0] += 1
                by_tactic[t][1] += int(c["any_alert"])
        rows = sorted(by_tactic.items(), key=lambda kv: (kv[0] == "unmapped", -kv[1][1] / max(kv[1][0], 1)))
        v["ART_TACTIC_TABLE"] = table(["Tactic", "Tests run", "Tests with an alert", "Rate"],
                                      [[t, n, a, f"{100 * a / n:.0f}%"] for t, (n, a) in rows]) + \
            "\n\n<sub>Tactics from Atomic Red Team's own `linux-index.csv`; a technique in several tactics counts in each.</sub>"

    if fp:
        s = fp["summary"]
        drops += s["kernel_drops"]
        v["FP"] = f"{s['alerts']} alerts in {s['hours'] * 60:.0f} min ({s['alerts_per_hour']:.1f}/hour)"
        st = fp["agent_stats"]
        v["IDLECPU"] = f"{st['agent_cpu_percent_of_one_core']:.1f}% of one core, {st['agent_rss_mb']:.0f} MB RSS"
        rows = [[f"`{k}`", n] for k, n in sorted(s["by_rule"].items(), key=lambda kv: -kv[1])]
        v["FP_TABLE"] = "\n".join([
            table(["Measure", "Result"], [
                ["Duration", f"{s['hours'] * 60:.0f} min"],
                ["Kernel events processed", f"{s['events']:,}"],
                ["Alerts (all counted as false positives)", f"**{s['alerts']}** ({s['alerts_per_hour']:.1f}/hour)"],
                ["Duplicates suppressed by the dedupe window", s["suppressed_duplicates"]],
                ["Agent CPU / memory", v["IDLECPU"]],
                ["Kernel drops", s["kernel_drops"]],
            ]),
            "",
            (table(["Rule", "Alerts"], rows) if rows else "No rule fired."),
            "",
            "Each alert is listed with its message in [`eval/results/benign.md`](eval/results/benign.md).",
        ])

    if ovh:
        for r in ovh["agent_runs"]:
            drops += r["kernel_drops"]
        w = ovh["workloads"]
        worst = min(w, key=lambda r: r["throughput_change_pct"])
        v["OVH"] = (f"{worst['throughput_change_pct']:+.1f}% worst case ({worst['workload'].split(' ')[0]}), "
                    + ", ".join(f"{r['throughput_change_pct']:+.1f}% {r['workload'].split(' ')[0]}" for r in w if r is not worst))
        v["OVH_TABLE"] = "\n".join([
            table(["Workload", "ops/s, agent off", "ops/s, agent on", "Change", "Events/s to user space",
                   "Agent CPU (1 core)", "eBPF cost per call"],
                  [[r["workload"], f"{r['ops_s_without']:,.0f}", f"{r['ops_s_with']:,.0f}",
                    f"**{r['throughput_change_pct']:+.1f}%**", f"{r['events_per_s']:,}",
                    f"{r['agent_cpu_pct_one_core']:.1f}%", f"{r['bpf_ns_per_invocation']} ns"] for r in w]),
            "",
            f"Median of {ovh['reps']} alternating runs × {ovh['seconds_per_run']} s, {ovh['cpus']} vCPUs, kernel {ovh['kernel']}. "
            "Per-program kernel cost (invocations, average ns) is in "
            "[`eval/results/overhead.md`](eval/results/overhead.md). The runs alternate agent off and on, but "
            "throughput still varies by several percent between runs (the connect workload came out faster with "
            "the agent on), so differences of that size are noise.",
        ])
        before = load("overhead-before-batching/overhead.json")
        if before:
            bp = {p["program"]: p["avg_ns"] for p in before["programs"]}
            ap_ = {p["program"]: p["avg_ns"] for p in ovh["programs"]}
            bw = {r["workload"]: r for r in before["workloads"]}
            prog_rows = [[f"`{k}`", f"{bp[k]:,.0f} ns", f"{ap_[k]:,.0f} ns", f"{bp[k] / ap_[k]:.1f}×"]
                         for k in ("handle_fork", "handle_exit", "handle_exec", "exit_connect", "on_file_open")
                         if k in bp and k in ap_]
            wl_rows = [[r["workload"], f"{bw[r['workload']]['agent_cpu_pct_one_core']:.1f}%",
                        f"{r['agent_cpu_pct_one_core']:.1f}%",
                        f"{bw[r['workload']]['throughput_change_pct']:+.1f}%", f"{r['throughput_change_pct']:+.1f}%"]
                       for r in w if r["workload"] in bw]
            v["OVH_TABLE"] += "\n\n" + "\n".join([
                "**Batched ring-buffer wakeups.** The first overhead run showed every program that emits an event "
                "costing over 20 µs, while `on_file_open`, which filters in the kernel and rarely emits, cost 0.7 µs. "
                "The difference was the reader wakeup on each `bpf_ringbuf_submit`, an inter-processor interrupt and "
                "therefore a VM exit under a hypervisor. Records are now submitted with `BPF_RB_NO_WAKEUP`, the reader is "
                "forced awake only once 256 KB is pending, and the agent polls on a 20 ms deadline so a lone event "
                "is still delivered promptly. Same machine, same method "
                "([before](eval/results/overhead-before-batching/overhead.md)):",
                "",
                table(["Program", "Before", "After", "Speed-up"], prog_rows),
                "",
                table(["Workload", "Agent CPU before", "Agent CPU after", "Throughput change before",
                       "Throughput change after"], wl_rows),
            ])
    if any(x is not None for x in (scen, art, fp, ovh)):
        v["DROPS"] = str(drops)
    return v


def fill(text, values):
    for k, val in values.items():
        block = "\n" in val
        new = f"<!--{k}-->\n{val}\n<!--/{k}-->" if block else f"<!--{k}-->{val}<!--/{k}-->"
        text = text.replace(f"@@{k}@@", new)
        text = re.sub(rf"<!--{k}-->.*?<!--/{k}-->", lambda _: new, text, flags=re.S)
    return text


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--atomic-index", default="/var/cache/nightjar/atomic-red-team/atomics/Indexes/Indexes-CSV/linux-index.csv")
    ap.add_argument("--readme", default=str(ROOT / "README.md"))
    a = ap.parse_args()
    vals = build(a.atomic_index)
    p = Path(a.readme)
    p.write_text(fill(p.read_text(encoding="utf-8"), vals), encoding="utf-8")
    left = sorted(set(re.findall(r"@@(\w+)@@", p.read_text(encoding="utf-8"))))
    print("filled:", ", ".join(sorted(vals)), "| still open:", ", ".join(left) or "none")
