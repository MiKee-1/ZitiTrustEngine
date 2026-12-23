"""The TrustEngine loop: one polling cycle after the other.

Each cycle:
  1. the collectors read the new lines of every source;
  2. the normalizer turns them into events and attributes them to identities;
  3. the detector finds the facts;
  4. the evaluator applies the policy and decides the levels;
  5. the store saves facts, decisions and the state of every component,
     so a restart goes on from here.

No action is taken on OpenZiti yet: the decisions are only recorded.

Run on an archived run, from the repo root:

  python3 -m trustengine.engine <run directory> --state <file.sqlite>
                                [--policy trustengine/policy.toml] [--interval 10]

A simulated clock moves one cycle at a time, as in trustengine.replay. If the
state file exists the run goes on from its checkpoint (--resume), so a run can
be stopped (--cycles) and restarted. The run directory is never written to.
"""

import argparse
from pathlib import Path

from trustengine.collectors import make_collectors
from trustengine.detector import Detector
from trustengine.evaluator import DEFAULT_POLICY, Evaluator, load_policy
from trustengine.events import format_time
from trustengine.normalizer import DEFAULT_DELAY, Normalizer
from trustengine.replay import DEFAULT_INTERVAL, load_identities
from trustengine.store import Store


class Engine:
    def __init__(self, logs_dir, identities, policy, store_path, delay=DEFAULT_DELAY):
        """identities: id -> {"name", "roles", "admin"}, as the Management API gives them."""
        names = {i: v["name"] for i, v in identities.items()}
        roles = {v["name"]: v["roles"] for v in identities.values()}
        admins = {v["name"] for v in identities.values() if v["admin"]}
        self.collectors = make_collectors(logs_dir)
        self.normalizer = Normalizer(names, delay)
        self.detector = Detector(policy["detector"], admins)
        self.evaluator = Evaluator(policy, roles)
        self.store = Store(store_path)
        # Everything that has to survive a restart, by name.
        self.components = {c.source: c for c in self.collectors}
        self.components |= {"normalizer": self.normalizer, "detector": self.detector,
                            "evaluator": self.evaluator}

    def resume(self):
        """Restores the last checkpoint; returns its cycle time, or None if there is none."""
        return self.store.load_checkpoint(self.components)

    def read(self):
        for c in self.collectors:
            self.normalizer.add(c.poll())

    def cycle(self, now):
        """One polling cycle at time `now`: returns (events, findings, decisions, alerts)."""
        self.read()
        events = self.normalizer.release(now)
        findings = self.detector.cycle(now, events)
        decisions, alerts = self.evaluator.cycle(now, findings)
        self.store.save_cycle(now, findings, self.evaluator.classify, decisions, self.components)
        return events, findings, decisions, alerts

    def close(self):
        self.store.close()


def run_archive(engine, interval=DEFAULT_INTERVAL, cycles=None):
    """Runs an archived run to its end (or for `cycles` cycles); yields each cycle's result.

    The files are complete, so the first reading gets everything and the
    simulated clock decides when each event comes out.
    """
    now = engine.resume()
    engine.read()
    if now is None:
        if not engine.normalizer.waiting:
            return
        now = engine.normalizer.waiting[0][0]
    done = 0
    while engine.normalizer.waiting and (cycles is None or done < cycles):
        now += interval
        done += 1
        yield now, engine.cycle(now)


def level_name(policy, level):
    return policy["levels"][level]["name"]


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("run_dir", type=Path)
    ap.add_argument("--state", type=Path, required=True, help="SQLite state file")
    ap.add_argument("--resume", action="store_true", help="go on from the state file's checkpoint")
    ap.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    ap.add_argument("--interval", type=float, default=DEFAULT_INTERVAL,
                    help="seconds between two polling cycles")
    ap.add_argument("--cycles", type=int, help="stop after this many cycles")
    args = ap.parse_args()
    if args.interval <= 0:
        ap.error("--interval must be positive")
    if args.state.resolve().is_relative_to(args.run_dir.resolve()):
        ap.error("--state must be outside the run directory")
    if args.state.exists() and not args.resume:
        ap.error(f"{args.state} exists: use --resume to go on from it, or another file")
    args.state.parent.mkdir(parents=True, exist_ok=True)

    policy = load_policy(args.policy)
    engine = Engine(args.run_dir, load_identities(args.run_dir), policy, args.state)
    n = 0
    for now, (_, _, decisions, alerts) in run_archive(engine, args.interval, args.cycles):
        n += 1
        for d in decisions:
            print(f"{format_time(now)}  {d.identity}: {level_name(policy, d.old_level)} -> "
                  f"{level_name(policy, d.new_level)}\n    {d.reason}")
        for a in alerts:
            print(f"{format_time(now)}  alert {a.kind} {a.identity or ''} {a.details}")
    print(f"\n{n} cycles of {args.interval:g} s; levels at the end:")
    for identity, (level, since, _) in engine.store.levels().items():
        print(f"  {identity:15}{level_name(policy, level):12}since {format_time(since)}")
    print("  every other identity: trusted")
    engine.close()


if __name__ == "__main__":
    main()
