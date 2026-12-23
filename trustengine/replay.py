"""Replay an archived run through the collectors and the normalizer.

A simulated clock moves forward one polling cycle at a time and each cycle only
gets the events that had already happened, as if the run were live, but without
waiting. No decision is taken here: the result is the stream of events.

Usage, from the repo root:

  python3 -m trustengine.replay <run directory> [--interval 10] [--out events.jsonl]

The run directory has the layout of logs/. Only the TrustEngine's sources are
read, plus the exported identity names, which stand in for the Management API.
The run directory is never written to.
"""

import argparse
import collections
import json
from pathlib import Path

from trustengine.collectors import make_collectors
from trustengine.events import format_time
from trustengine.normalizer import DEFAULT_DELAY, Normalizer

DEFAULT_INTERVAL = 10.0   # seconds between two polling cycles


def load_identities(run_dir):
    """Identity id -> {"name", "roles", "admin"}, from the exports made during the run.

    They stand in for the Management API, which will give the same fields live.
    """
    identities = {}
    for path in sorted(Path(run_dir).glob("identities/*.json")):
        with open(path) as f:
            for i in json.load(f)["data"]:
                identities[i["id"]] = {"name": i["name"], "roles": i.get("roleAttributes") or [],
                                       "admin": bool(i.get("isAdmin"))}
    return identities


def load_names(run_dir):
    """Identity id -> name."""
    return {i: v["name"] for i, v in load_identities(run_dir).items()}


class Replay:
    def __init__(self, run_dir, interval=DEFAULT_INTERVAL, delay=DEFAULT_DELAY):
        self.interval = interval
        self.collectors = make_collectors(run_dir)
        self.normalizer = Normalizer(load_names(run_dir), delay)

    def cycles(self):
        """Yields (time of the cycle, its events), empty cycles included."""
        # The files are complete: the first reading already returns everything,
        # and the clock decides when each event comes out.
        for collector in self.collectors:
            self.normalizer.add(collector.poll())
        if not self.normalizer.waiting:
            return
        now = self.normalizer.waiting[0][0]
        while self.normalizer.waiting:
            now += self.interval
            yield now, self.normalizer.release(now)


def print_summary(replay, events, cycles):
    normalizer = replay.normalizer
    print(f"{len(events)} events in {cycles} cycles of {replay.interval:g} s, "
          f"{format_time(events[0].ts)} - {format_time(events[-1].ts)}")

    per_source = collections.Counter(e.source for e in events)
    print("\nlines read = events + discarded")
    for c in replay.collectors:
        discarded = c.discarded + collections.Counter(
            {reason: n for (source, reason), n in normalizer.discarded.items() if source == c.source})
        print(f"  {c.source:18}{c.lines_read:6} = {per_source[c.source]:5} + {discarded.total()}")
        for reason, n in discarded.most_common():
            print(f"  {'':18}{n:6}   {reason}")
        for name in c.incomplete_files():
            print(f"  {'':18}incomplete last line, not read: {name}")
        if normalizer.late[c.source]:
            print(f"  {'':18}{normalizer.late[c.source]} events out of order")

    print("\nevents per identity, IP and type")
    groups = collections.Counter(
        (e.identity or e.attribution.upper(), e.ip or "-", e.type) for e in events)
    for (identity, ip, type_), n in sorted(groups.items()):
        print(f"  {identity:15}{ip:13}{type_:26}{n:6}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("run_dir", type=Path)
    ap.add_argument("--interval", type=float, default=DEFAULT_INTERVAL,
                    help="seconds between two polling cycles")
    ap.add_argument("--out", type=Path, help="also write the events here, one JSON per line")
    args = ap.parse_args()
    if args.interval <= 0:
        ap.error("--interval must be positive")
    if args.out and args.out.resolve().is_relative_to(args.run_dir.resolve()):
        ap.error("--out must be outside the run directory")

    replay = Replay(args.run_dir, args.interval)
    events, cycles = [], 0
    for _, new in replay.cycles():
        cycles += 1
        events += new
    if not events:
        ap.error(f"no events found in {args.run_dir}")
    print_summary(replay, events, cycles)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with open(args.out, "w") as f:
            f.writelines(e.to_json() + "\n" for e in events)


if __name__ == "__main__":
    main()
