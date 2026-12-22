"""Check the replay against analysis/ip_identity.py on archived runs.

Every line of modbus.log must get the same identity from both. The two share
the same rules but no code: one works afterwards on the whole file, the other
one event at a time. The replay must also give the same events whatever the
polling interval.

Usage, from the repo root (not a unit test: it needs the archives):

  python3 -m trustengine.tests.compare_ip_identity <run directory>...
"""

import collections
import re
import subprocess
import sys
from pathlib import Path

from trustengine.events import format_time
from trustengine.replay import Replay

SCRIPT = Path(__file__).parents[2] / "analysis" / "ip_identity.py"
INTERVALS = (1, 10, 60)


def reference(run_dir):
    """(time, ip, function, pdu, identity) per Modbus line, from ip_identity.py."""
    out = subprocess.run(
        [sys.executable, SCRIPT, "--events", f"{run_dir}/controller/events.json",
         "--zeek", f"{run_dir}/zeek/*/modbus.log", "--names", f"{run_dir}/identities/*.json"],
        capture_output=True, text=True, check=True).stdout
    rows = collections.Counter()
    for line in out.splitlines():
        columns = line.split("\t")
        if len(columns) == 5 and not line.startswith("#"):
            who = columns[4]
            if who.startswith("UNKNOWN"):
                who = "UNKNOWN"
            else:
                who = re.sub(r" \(login(\+circuit)?\)", "", who)
            rows[(*columns[:4], who)] += 1
    return rows


def replayed(events):
    rows = collections.Counter()
    for e in events:
        if e.source == "zeek-modbus":
            who = e.identity or e.attribution.upper()
            if "candidates" in e.details:
                who += ": " + ", ".join(e.details["candidates"])
            rows[format_time(e.ts).removesuffix("Z"), e.ip, e.details["func"],
                 e.details["pdu"], who] += 1
    return rows


def main():
    failed = False
    for run_dir in sys.argv[1:]:
        streams = [[e for _, new in Replay(run_dir, i).cycles() for e in new] for i in INTERVALS]
        expected, got = reference(run_dir), replayed(streams[0])
        missing, extra = expected - got, got - expected
        same_stream = all(s == streams[0] for s in streams)
        ok = bool(expected) and not missing and not extra and same_stream
        failed |= not ok
        per_ip = collections.Counter()
        for (_, ip, _, _, who), n in got.items():
            per_ip[f"{ip} {who}"] += n
        print(f"{'OK  ' if ok else 'FAIL'} {Path(run_dir).name}: {expected.total()} Modbus lines, "
              f"{missing.total() + extra.total()} differences"
              f"{'' if same_stream else ', events depend on the interval'}")
        for who, n in sorted(per_ip.items()):
            print(f"       {n:5}  {who}")
        for label, rows in (("only ip_identity.py", missing), ("only replay", extra)):
            for row in sorted(rows):
                print(f"       {label}: {' '.join(row)}")
    sys.exit(failed or len(sys.argv) < 2)


if __name__ == "__main__":
    main()
