"""Runs the TrustEngine on the live lab, one cycle every `--interval` seconds.

Two modes: "active" applies the decisions to OpenZiti, "observe" only prints
and stores them. The state file belongs to the mode it was created in. The
credentials come from the environment and are never printed: ZITI_USER and
ZITI_PWD for the controller, TRUSTENGINE_ADMIN_USER and TRUSTENGINE_ADMIN_PWD
for the admin interface (trustengine.admin), started with --admin.

  python3 -m trustengine.live --logs /logs --state /state/trustengine.sqlite
                              --url https://ziti-controller:1281 --ca /ca/ca.pem
                              --mode active --admin 10.19.2.40:8080

Output, one line per piece of news (everything else is in the state file):
  fact      a fact that was not there in the previous cycle, with its class
  DECISION  a change of trust level, with its reason
  ACTION    a change made on OpenZiti, or the error that prevented it
  REFUSED   a request of the administrator that no longer applies
  malformed records, which are discarded
"""

import argparse
import os
import signal
import sys
import threading
import time
from pathlib import Path

from trustengine.actuator import Actuator
from trustengine.admin import AdminServer
from trustengine.engine import Engine, level_name
from trustengine.evaluator import DEFAULT_POLICY, load_policy
from trustengine.events import format_time
from trustengine.identities import Identities
from trustengine.management import ManagementClient, ManagementCollector
from trustengine.replay import DEFAULT_INTERVAL
from trustengine.store import fact_key

STATUS_EVERY = 60   # cycles between two status lines


def log(text, ts=None):
    print(f"{format_time(time.time() if ts is None else ts)[:19]}Z  {text}", flush=True)


class Reporter:
    """Prints what is new in each cycle."""

    def __init__(self, engine, policy):
        self.engine = engine
        self.policy = policy
        self.facts = set()     # those of the previous cycle
        self.api_error = None
        self.malformed = engine.normalizer.malformed()

    def cycle(self, now, findings, decisions):
        classify, facts = self.engine.evaluator.classify, set()
        for f in findings:
            cls = classify(f)
            key = fact_key(f.kind, cls, f.identity, f.trust, f.details)
            if key not in self.facts:
                origin = f.origins[0] if f.origins else "-"
                log(f"fact {f.kind} ({cls}, {f.trust}) {f.identity or 'no identity'} "
                    f"{f.details} from {origin}", now)
            facts.add(key)
        self.facts = facts
        malformed = self.engine.normalizer.malformed()
        for source, n in malformed.items():
            if n > self.malformed.get(source, 0):
                log(f"{n - self.malformed.get(source, 0)} malformed records from {source}, "
                    f"{n} in all", now)
        self.malformed = malformed
        self.decisions(now, decisions)

    def decisions(self, now, decisions):
        for d in decisions:
            action = self.policy["levels"][d.new_level]["action"]
            note = "" if action == "none" or self.engine.actuator else f" [observe only: {action!r} not done]"
            log(f"DECISION {d.identity}: {level_name(self.policy, d.old_level)} -> "
                f"{level_name(self.policy, d.new_level)}{note}: {d.reason}", now)

    def requests(self, now, decisions, refused):
        self.decisions(now, decisions)
        for identity, reason in refused:
            log(f"REFUSED restore of {identity}: {reason}", now)

    def actions(self, actions):
        for a in actions:
            log(f"ACTION {a.identity}: {a.action}" + (f" FAILED: {a.error}" if a.error else ""), a.ts)

    def api(self):
        error = self.engine.management.error
        if error != self.api_error:
            log(f"Management API not available: {error}" if error else "Management API available")
        self.api_error = error

    def status(self, cycles, seconds):
        evaluator = self.engine.evaluator
        levels = ", ".join(
            f"{i} {level_name(self.policy, evaluator.level_of(i))}"
            for i in sorted(evaluator.roles) if evaluator.in_scope(i))
        log(f"status: {cycles} cycles, last one {seconds:.2f} s, levels: {levels}")


def run(engine, policy, interval, stop, admin=None):
    """Until `stop` is set; a cycle in progress is always finished.

    admin: the AdminServer to keep informed, if there is one.
    """
    last = engine.resume()
    report = Reporter(engine, policy)
    if last is None:
        # Without the identities no gateway would be recognized.
        while not stop.is_set():
            now = time.time()
            decisions = engine.start(now)
            report.api()
            report.cycle(now, [], decisions)
            if engine.management.error is None:
                break
            stop.wait(interval)
        last = now
        log("first start: older logs only used to know which IP is whose")
    else:
        log(f"going on from the cycle of {format_time(last)[:19]}Z")

    cycles = 0
    next_cycle = time.monotonic()
    while not stop.is_set():
        began = time.monotonic()
        now = time.time()
        for at, (_, findings, decisions, _) in engine.advance(last, now, interval):
            report.cycle(at, findings, decisions)
        decisions, refused = engine.apply_requests(now)
        report.requests(now, decisions, refused)
        report.actions(engine.act())
        last = now
        report.api()
        if admin is not None:
            admin.publish(now, engine.management)
        if cycles % STATUS_EVERY == 0:
            report.status(cycles + 1, time.monotonic() - began)
        cycles += 1
        # Fixed pace; a cycle that took too long only delays the next one.
        next_cycle = max(next_cycle + interval, time.monotonic())
        stop.wait(next_cycle - time.monotonic())


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--logs", type=Path, required=True)
    ap.add_argument("--state", type=Path, required=True, help="SQLite state file")
    ap.add_argument("--url", required=True, help="Edge Management API")
    ap.add_argument("--ca", type=Path, required=True, help="CA of the controller's certificate")
    ap.add_argument("--mode", choices=("observe", "active"), default="observe")
    ap.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    ap.add_argument("--interval", type=float, default=DEFAULT_INTERVAL,
                    help="seconds between two polling cycles")
    ap.add_argument("--admin", metavar="IP:PORT", help="address of the admin interface")
    args = ap.parse_args()
    if args.interval <= 0:
        ap.error("--interval must be positive")
    user, password = (os.environ.get(f"TRUSTENGINE_ADMIN_{v}") for v in ("USER", "PWD"))
    if args.admin and not (user and password):
        ap.error("--admin needs TRUSTENGINE_ADMIN_USER and TRUSTENGINE_ADMIN_PWD")

    stop = threading.Event()
    for s in (signal.SIGTERM, signal.SIGINT):   # docker stop, Ctrl-C
        signal.signal(s, lambda *_: stop.set())

    policy = load_policy(args.policy)
    identities = Identities()
    client = ManagementClient(args.url, os.environ["ZITI_USER"], os.environ["ZITI_PWD"], args.ca)
    management = ManagementCollector(client, identities, policy["scope"]["roles"])
    actuator = Actuator(client, policy) if args.mode == "active" else None
    try:
        engine = Engine(args.logs, identities, policy, args.state, management=management,
                        actuator=actuator)
    except ValueError as e:
        # A clean exit: Compose restarts the container after a failure, and
        # trying again would not help.
        log(f"not started: {e}")
        sys.exit(0)
    log(f"TrustEngine started, {args.mode} mode, a cycle every {args.interval:g} s")
    admin = None
    if args.admin:
        host, port = args.admin.rsplit(":", 1)
        admin = AdminServer((host, int(port)), args.state, policy, args.mode, user, password)
        admin.start()
        log(f"admin interface on http://{args.admin}")
    run(engine, policy, args.interval, stop, admin)
    engine.close()
    log("stopped")


if __name__ == "__main__":
    main()
