"""Are restored gateways stable? Times and false positives of the recovery run.

Reads the same files as analysis.run_times, from runs of scenarios/recovery.

  python3 -m analysis.recovery_times <run directory>...

For each attack, seconds from its start (decision, denied, block) and seconds
from when the administrator asked for the restore (applied, access, sending,
trusted):

  decision  cycle that decided the quarantine
  denied    first send denied after the role was changed
  block     cycle that decided the block
  applied   cycle that applied the restore
  access    access role given on the controller
  sending   first send that got through
  trusted   level back to trusted

Then the two quiet periods, before the attacks and after the restores: sends,
levels that got worse (false positives) and evidence found with nothing going on.
"""

import argparse
import json
import re
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from analysis.run_times import GAP_S, LEVELS, epoch, longest_gap, read_sends

STEPS = ["decision", "denied", "block", "applied", "access", "sending", "trusted"]


def first(items):
    return min(items, default=None)


def analyse(run_dir):
    """{"run", "attacks": [...], "quiet": [...], "problems": [...]}"""
    run_dir = Path(run_dir)
    [truth_path] = run_dir.glob("runs/*.jsonl")
    truth = [json.loads(line) for line in open(truth_path)]
    out = {"run": truth[0]["run"], "attacks": [], "quiet": [], "problems": []}
    if truth[-1]["event"] != "run-end":
        out["problems"].append("the run did not end")
        return out
    if truth[0]["dirty"] != "no":
        out["problems"].append("uncommitted code")
    logs = {p.parent.name: p for p in sorted(run_dir.glob("poller/*/poller-*.log"))}
    sends = {g: read_sends(p) for g, p in logs.items()}
    with closing(sqlite3.connect(f"file:{truth_path.with_suffix('.sqlite')}?mode=ro", uri=True)) as db:
        attacks(out, db, truth, sends)
        quiet(out, db, truth, sends, logs)
        failed = db.execute("SELECT COUNT(*) FROM actions WHERE error IS NOT NULL").fetchone()[0]
    if failed:
        out["problems"].append(f"{failed} actions failed")
    output = truth_path.with_suffix(".trustengine.log")
    if output.exists():
        seconds = [float(s) for s in re.findall(r"last one ([\d.]+) s", output.read_text())]
        out["slowest_cycle"] = max(seconds, default=None)
    return out


def attacks(out, db, truth, sends):
    end = epoch(truth[-1]["t"])
    starts = [(epoch(e["t"]), e["gateway"]) for e in truth if e["event"] == "attack-start"]
    for start, gateway in starts:
        until = first(t for t, g in starts if g == gateway and t > start) or end
        asked = first(epoch(e["t"]) for e in truth if e["event"] == "restore-asked"
                      and e["gateway"] == gateway and start < epoch(e["t"]) < until)
        a = {"gateway": gateway, "start": start, "restored": None}
        out["attacks"].append(a)

        def decided(level, since):
            return first(c for c, in db.execute(
                "SELECT cycle FROM decisions WHERE identity = ? AND new_level = ?"
                " AND cycle >= ? AND cycle < ?", (gateway, level, since, until)))

        def role(name, since):
            return first(t for t, in db.execute(
                "SELECT ts FROM actions WHERE identity = ? AND action = ? AND error IS NULL"
                " AND ts >= ? AND ts < ?", (gateway, f"role set to {name}", since, until)))

        def send(granted, since):
            return first(t for t, ok in sends[gateway] if ok == granted and since <= t < until)

        times = {"decision": decided(2, start), "block": decided(3, start)}
        acted = role("quarantine", start)
        times["denied"] = send(False, acted) if acted else None
        for step, t in times.items():
            if t is not None:
                a[step] = t - start
        for step in ("decision", "denied"):
            if step not in a:
                out["problems"].append(f"{gateway}: no {step} after the attack")
        if asked is None:
            continue
        # The request is stored by the page right after it was asked.
        applied = first(done for done, in db.execute(
            "SELECT done FROM requests WHERE identity = ? AND outcome = 'applied'"
            " AND ts >= ? AND ts < ?", (gateway, asked - 1, until)))
        if applied is None:
            out["problems"].append(f"{gateway}: restore not applied")
            continue
        times = {"applied": applied, "access": role("gateway-access", applied),
                 "trusted": decided(0, applied)}
        times["sending"] = send(True, times["access"]) if times["access"] else None
        for step, t in times.items():
            if t is None:
                out["problems"].append(f"{gateway}: no {step} after the restore")
            else:
                a[step] = t - asked
        a["restored"] = times["sending"]


def quiet(out, db, truth, sends, logs):
    """The periods with no attack and no restore in progress."""
    began, end = epoch(truth[0]["t"]), epoch(truth[-1]["t"])
    if not out["attacks"]:
        out["problems"].append("no attack")
        return
    periods = [("before the attacks", began, out["attacks"][0]["start"])]
    restored = [a["restored"] for a in out["attacks"] if a["restored"] is not None]
    if restored:
        periods.append(("after the restores", max(restored),
                        first(a["start"] for a in out["attacks"] if a["start"] > max(restored)) or end))
    marks = ",".join("?" * len(logs))
    for name, start, stop in periods:
        q = {"period": name, "hours": (stop - start) / 3600, "granted": 0, "failed": 0}
        for g in logs:
            during = [ok for t, ok in sends[g] if start <= t < stop]
            q["granted"] += sum(during)
            q["failed"] += len(during) - sum(during)
            gap = longest_gap(logs[g], start, stop)
            if gap > GAP_S:
                out["problems"].append(f"{g} silent for {gap:.0f} s {name}: did the lab stop?")
        q["false_positives"] = [
            f"{g} {LEVELS[new]} {cycle - start:.0f} s into it: {reason}"
            for cycle, g, new, reason in db.execute(
                "SELECT cycle, identity, new_level, reason FROM decisions"
                " WHERE new_level > old_level AND cycle >= ? AND cycle < ? ORDER BY id", (start, stop))]
        q["evidence"] = [f"{kind} on {g}, {cycles} cycles" for kind, g, cycles in db.execute(
            "SELECT kind, identity, cycles FROM findings WHERE class IN ('hard', 'soft')"
            f" AND last_cycle >= ? AND cycle < ? AND identity IN ({marks})", (start, stop, *logs))]
        out["quiet"].append(q)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("runs", nargs="+", type=Path)
    bad = False
    for run in ap.parse_args().runs:
        r = analyse(run)
        print(f"\n{r['run']}")
        print(f"  {'attack on':12}" + "".join(f"{s:>10}" for s in STEPS))
        for a in r["attacks"]:
            print(f"  {a['gateway']:12}" + "".join(
                f"{a[s]:10.1f}" if s in a else f"{'-':>10}" for s in STEPS))
        for q in r["quiet"]:
            print(f"  {q['period']}: {q['hours']:.2f} h, {q['granted']} sends granted,"
                  f" {q['failed']} failed, {len(q['false_positives'])} false positives")
            for line in q["false_positives"]:
                print(f"    FALSE POSITIVE {line}")
            for line in q["evidence"]:
                print(f"    evidence: {line}")
        if r.get("slowest_cycle") is not None:
            print(f"  slowest cycle among the status lines: {r['slowest_cycle']:.2f} s")
        for p in r["problems"]:
            print(f"  PROBLEM {p}")
        bad |= bool(r["problems"]) or any(q["false_positives"] for q in r["quiet"])
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
