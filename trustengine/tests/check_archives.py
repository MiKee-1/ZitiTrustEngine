"""Runs the TrustEngine on archived runs and checks its decisions.

For each run it compares the outcome with what the scenario expects, checks
that no fact on a gateway comes before the attack, prints the delay between
the start of the attack and the first evidence, and checks that a run stopped
halfway and restarted from its state file decides exactly the same.

Only this test reads the truth file (runs/*.jsonl): it is the label used to
judge the TrustEngine, never one of its sources.

Usage, from the repo root (state files go to a temporary directory):

  python3 -m trustengine.tests.check_archives ../archivio/run-2026*
"""

import json
import sys
import tempfile
from datetime import datetime
from pathlib import Path

from trustengine.engine import Engine, run_archive
from trustengine.evaluator import load_policy
from trustengine.identities import Identities
from trustengine.replay import load_identities

TRUSTED, SUSPECT, QUARANTINE, BLOCKED = range(4)

# Scenario (from the truth file) -> the hard evidence expected on the target,
# None if the target must never be quarantined.
EXPECTED = {
    "control": None,
    "poller-stopped": None,        # handled by the native posture check
    "write-tampered-poller": "modbus_write",
    "write-separate-process": "modbus_write",
    "fake-poller": "sends_without_reads",
    "cloned-identity": "cloned_identity",
}


def epoch(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def read_truth(run_dir):
    """(scenario, target, start of the attack phase, time of its first action)."""
    [path] = Path(run_dir).glob("runs/*.jsonl")
    lines = [json.loads(line) for line in open(path)]
    start = next(line for line in lines if line["event"] == "run-start")
    phase = next(epoch(line["t"]) for line in lines
                 if line["event"] == "phase-start" and line["phase"] == "attack")
    action = next(epoch(line["t"]) for line in lines
                  if line["event"] == "action" and epoch(line["t"]) >= phase)
    return start["scenario"], start["target"], phase, action


def run(run_dir, state, policy, cycles=None):
    """Runs the engine; returns every cycle's findings and decisions."""
    engine = Engine(run_dir, Identities(load_identities(run_dir)), policy, state)
    out = list(run_archive(engine, cycles=cycles))
    engine.close()
    return out


def check(run_dir, policy, tmp):
    scenario, target, phase, action = read_truth(run_dir)
    expected = EXPECTED[scenario]
    gateways = {v["name"] for v in load_identities(run_dir).values() if "gateway" in v["roles"]}
    cycles = run(run_dir, tmp / "whole.sqlite", policy)
    findings = [f for _, (_, fs, _, _) in cycles for f in fs]
    decisions = [d for _, (_, _, ds, _) in cycles for d in ds]
    problems = []

    # Nothing on any gateway before the attack.
    early = [f for f in findings if f.identity in gateways and f.cycle < phase
             and policy["facts"].get(f.kind) in ("hard", "soft")]
    if early:
        problems.append(f"{len(early)} facts before the attack, first {early[0].kind}")

    # Every gateway but the target stays trusted.
    for d in decisions:
        if d.identity != target:
            problems.append(f"{d.identity} changed level: {d.reason}")

    on_target = [d for d in decisions if d.identity == target]
    quarantine = next((d for d in on_target if d.new_level >= QUARANTINE), None)
    if expected is None and quarantine:
        problems.append(f"{target} quarantined: {quarantine.reason}")
    if expected is not None:
        if quarantine is None:
            problems.append(f"{target} never quarantined")
        elif not quarantine.reason.startswith(f"hard evidence: {expected}"):
            problems.append(f"{target} quarantined for another reason: {quarantine.reason}")

    # Stopped halfway and restarted from the state file: same decisions.
    half = len(cycles) // 2
    first = run(run_dir, tmp / "restart.sqlite", policy, cycles=half)
    second = run(run_dir, tmp / "restart.sqlite", policy)
    restarted = [d for _, (_, _, ds, _) in first + second for d in ds]
    if restarted != decisions or len(first) + len(second) != len(cycles):
        problems.append("restarted run decided differently")

    levels = [d.new_level for d in on_target]
    names = [policy["levels"][lvl]["name"] for lvl in levels] or ["trusted"]
    line = {"run": Path(run_dir).name.removeprefix("run-"), "target": target,
            "levels": " -> ".join(names), "problems": problems}
    if quarantine:
        evidence = quarantine.findings[0]
        line["delay"] = (quarantine.cycle - action, evidence["first_ts"] - action,
                         quarantine.cycle - evidence["first_ts"])
    blocked = next((d for d in on_target if d.new_level == BLOCKED), None)
    if blocked:
        line["blocked_after"] = blocked.cycle - quarantine.cycle
    return line


def main():
    policy = load_policy()
    failed = False
    print("delays from the attack's first action: decision / first evidence event / "
          "evidence to decision\n")
    for run_dir in sys.argv[1:]:
        with tempfile.TemporaryDirectory() as tmp:
            r = check(run_dir, policy, Path(tmp))
        delay = ""
        if "delay" in r:
            delay = "  delay {:5.1f} s / {:5.1f} s / {:4.1f} s".format(*r["delay"])
        if "blocked_after" in r:
            delay += f", blocked {r['blocked_after']:.0f} s after the quarantine"
        status = "OK  " if not r["problems"] else "FAIL"
        print(f"{status} {r['run']:42} {r['target']:10} {r['levels']}{delay}")
        for p in r["problems"]:
            print(f"       {p}")
        failed |= bool(r["problems"])
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
