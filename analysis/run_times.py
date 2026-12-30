"""Reaction times and false positives of the TrustEngine, from scenario runs.

Each run directory has the layout of logs/ and holds one run made with the
TrustEngine in active mode. What is compared:

  - runs/<id>.jsonl    the ground truth: what was done, and when
  - runs/<id>.sqlite   the TrustEngine's state: facts, decisions, actions
  - the poller logs    every send to the historian, granted or denied, of the
                       gateway and of the attacker

All the times come from the same clock: every container uses the host's.

Usage, from the repo root:

  python3 -m analysis.run_times <run directory>... [--csv times.csv]

Seconds from the start of the attack (its first action in the ground truth):

  evidence    first event of the hard evidence that led to the quarantine; for
              combined evidence, the cycle that found the first of its signals
  decision    cycle that decided the quarantine
  action      role changed on the controller
  denied      start of the first send denied after the action, among the senders
              that had access before it: a clone whose tunneler was not ready yet
              had none to lose. Sends are 10 s apart (3 s for the fast clone), so
              access may have ended earlier
  block       cycle that decided the block

"late" counts the sends that still went through after the action, "stolen" all
those of the attacker that reached the historian.

A false positive is a level that gets worse when nothing explains it: on a
gateway that is not the target, or outside the attack. The run is also marked
if it did not end, if the lab stopped (a gap in a healthy gateway's log), or if
the outcome is not the expected one.
"""

import argparse
import csv
import json
import re
import sqlite3
import statistics
import sys
from contextlib import closing
from datetime import datetime
from pathlib import Path

TRUSTED, SUSPECT, QUARANTINE, BLOCKED = range(4)
LEVELS = ["trusted", "suspect", "quarantine", "blocked"]

# Scenario -> (worst level expected on the target, start of the quarantine's reason).
# After the quarantine only what does not go through Ziti goes on: Modbus writes
# and the clone's reads are new hard evidence, sends to the historian are not.
EXPECTED = {
    "control": (TRUSTED, None),
    "poller-stopped": (TRUSTED, None),
    "write-tampered-poller": (BLOCKED, "hard evidence: modbus_write"),
    "write-separate-process": (BLOCKED, "hard evidence: modbus_write"),
    "fake-poller": (QUARANTINE, "hard evidence: sends_without_reads"),
    "cloned-identity": (BLOCKED, "hard evidence: cloned_identity"),
    "second-poller": (QUARANTINE, "combined evidence"),
}

# What happened up to the end of the attack may be decided in the next cycle:
# 10 s, plus the 2 s the events wait.
MARGIN_S = 15
GAP_S = 30       # a healthy gateway writes a line every 10 s
STEPS = ["evidence", "decision", "action", "denied", "block"]

# A line of the polling loop, or of the attacker's client of scenario 3.
SEND = re.compile(r"^(\S+Z) .*?(read|value)=\S+ post=(\S+).*?(\d+)ms")


def epoch(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def read_sends(path):
    """[(start, granted)] of every send in a log."""
    sends = []
    for line in open(path):
        m = SEND.match(line)
        if m:
            # The polling loop writes the line after the send, the attacker's
            # client gives the time it started.
            took = int(m.group(4)) / 1000 if m.group(2) == "read" else 0
            sends.append((epoch(m.group(1)) - took, m.group(3) == "201"))
    return sends


def longest_gap(path, start, end):
    """Longest silence of a poller log between start and end."""
    times = []
    for line in open(path):
        try:
            times.append(epoch(line.split()[0]))
        except (ValueError, IndexError):
            continue
    times = [start] + [t for t in times if start < t < end] + [end]
    return max(b - a for a, b in zip(times, times[1:]))


def analyse(run_dir):
    run_dir = Path(run_dir)
    [truth_path] = run_dir.glob("runs/*.jsonl")
    truth = [json.loads(line) for line in open(truth_path)]
    run = truth[0]
    scenario, target = run["scenario"], run["target"]
    times = {(e["event"], e.get("phase")): epoch(e["t"]) for e in truth}
    out = {"run": run["run"], "scenario": scenario, "target": target, "problems": [],
           "false_positives": []}
    if scenario == "cloned-identity":
        out["scenario"] += f" {run['clone_interval_s']}s"
    if ("run-end", None) not in times:
        out["problems"].append("the run did not end")
        return out
    if run["dirty"] != "no":
        out["problems"].append("uncommitted code")
    began, ended = times["run-start", None], times["run-end", None]
    phase, over = times["phase-start", "attack"], times["phase-end", "attack"]
    attack = next(epoch(e["t"]) for e in truth if e["event"] == "action" and epoch(e["t"]) >= phase)

    logs = {p.parent.name: p for p in run_dir.glob("poller/*/poller-*.log")}
    healthy = [g for g in logs if g != target]
    out["healthy_hours"] = len(healthy) * (ended - began) / 3600
    for g in healthy:
        gap = longest_gap(logs[g], began, ended)
        if gap > GAP_S:
            out["problems"].append(f"{g} silent for {gap:.0f} s: did the lab stop?")

    state = truth_path.with_suffix(".sqlite")
    if not state.exists():
        out["problems"].append(f"no {state.name}")
        return out
    with closing(sqlite3.connect(f"file:{state}?mode=ro", uri=True)) as db:
        measure(out, db, run_dir, logs, target, scenario, began, attack, over)
    return out


def measure(out, db, run_dir, logs, target, scenario, began, attack, over):
    """Adds to `out` what the TrustEngine did, compared with the attack."""
    decisions = db.execute("SELECT cycle, identity, old_level, new_level, reason, findings"
                           " FROM decisions WHERE cycle >= ? ORDER BY id", (began,)).fetchall()
    attacked = scenario not in ("control", "poller-stopped")
    for cycle, identity, old, new, reason, _ in decisions:
        in_attack = attacked and identity == target and attack <= cycle <= over + MARGIN_S
        if new > old and not in_attack:
            out["false_positives"].append(f"{identity} {LEVELS[new]} at {cycle - began:.0f} s: {reason}")

    on_target = [d for d in decisions if d[1] == target]
    worst = max((d[3] for d in on_target), default=TRUSTED)
    out["outcome"] = LEVELS[worst]
    level, evidence = EXPECTED[scenario]
    if worst != level:
        out["problems"].append(f"{LEVELS[worst]}, expected {LEVELS[level]}")
    failed = db.execute("SELECT COUNT(*) FROM actions WHERE error IS NOT NULL AND ts >= ?",
                        (began,)).fetchone()[0]
    if failed:
        out["problems"].append(f"{failed} actions failed")

    quarantine = next((d for d in on_target if d[3] == QUARANTINE and d[0] >= attack), None)
    if quarantine is None:
        return
    decided, _, _, _, reason, findings = quarantine
    findings = json.loads(findings)
    if evidence and not reason.startswith(evidence):
        out["problems"].append(f"another reason: {reason}")
    out["decision"] = decided - attack
    if reason.startswith("hard evidence"):
        out["evidence"] = findings[0]["first_ts"] - attack
    else:
        kinds = [f["kind"] for f in findings]
        [first] = db.execute("SELECT MIN(cycle) FROM findings WHERE identity = ? AND cycle >= ?"
                             f" AND kind IN ({','.join('?' * len(kinds))})",
                             (target, attack, *kinds)).fetchone()
        out["evidence"] = first - attack
    block = next((d[0] for d in on_target if d[3] == BLOCKED), None)
    if block is not None:
        out["block"] = block - attack
    acted = db.execute("SELECT MIN(ts) FROM actions WHERE identity = ? AND ts >= ? AND error IS NULL"
                       " AND action LIKE 'role set to quarantine%'", (target, decided)).fetchone()[0]
    if acted is None:
        out["problems"].append("quarantine never applied")
        return
    out["action"] = acted - attack

    # The attacker's sends too: the identity is one, so is its access.
    attacker = [read_sends(p) for suffix in ("posts", "clone-poller", "second-poller")
                for p in run_dir.glob(f"runs/*.{suffix}.log")]
    out["stolen"] = sum(granted for sends in attacker for _, granted in sends)
    senders = [[s for s in read_sends(logs[target]) if s[0] >= began], *attacker]
    out["late"] = sum(granted for sends in senders for start, granted in sends if start >= acted)
    after = sorted(s for sends in senders
                   if any(granted for start, granted in sends if start < acted)
                   for s in sends if s[0] >= acted)
    denied = next((start for start, granted in after if not granted), None)
    if denied is None:
        out["problems"].append("no send was denied")
    else:
        out["denied"] = denied - attack


def show(value):
    return "-" if value is None else f"{value:.1f}"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("runs", nargs="+", type=Path)
    ap.add_argument("--csv", type=Path, help="also write one row per run to this file")
    args = ap.parse_args()
    rows = [analyse(r) for r in args.runs]

    print(f"{'run':44}{'outcome':12}" + "".join(f"{s:>10}" for s in STEPS) + f"{'late':>6}{'stolen':>8}")
    for r in rows:
        print(f"{r['run']:44}{r.get('outcome', '-'):12}"
              + "".join(f"{show(r.get(s)):>10}" for s in STEPS) + f"{r.get('late', '-'):>6}{r.get('stolen', '-'):>8}")
        for p in r["problems"]:
            print(f"    PROBLEM {p}")
        for p in r["false_positives"]:
            print(f"    FALSE POSITIVE {p}")

    print("\nmin / median / max, runs without problems only")
    good = [r for r in rows if not r["problems"]]
    for scenario in sorted({r["scenario"] for r in good if "decision" in r}):
        group = [r for r in good if r["scenario"] == scenario and "decision" in r]
        print(f"{scenario} ({len(group)} runs)")
        for s in STEPS:
            v = [r[s] for r in group if s in r]
            if v:
                print(f"    {s:10}{min(v):7.1f} /{statistics.median(v):7.1f} /{max(v):7.1f} s")
    hours = sum(r.get("healthy_hours", 0) for r in rows)
    print(f"\nfalse positives: {sum(len(r['false_positives']) for r in rows)}"
          f" ({hours:.1f} hours of gateways never attacked)")

    if args.csv:
        with open(args.csv, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["run", "scenario", "outcome", *STEPS, "late", "stolen", "false_positives", "problems"])
            for r in rows:
                w.writerow([r["run"], r["scenario"], r.get("outcome", ""),
                            *(f"{r[s]:.3f}" if s in r else "" for s in STEPS), r.get("late", ""), r.get("stolen", ""),
                            len(r["false_positives"]), "; ".join(r["problems"])])
    sys.exit(1 if any(r["problems"] or r["false_positives"] for r in rows) else 0)


if __name__ == "__main__":
    main()
