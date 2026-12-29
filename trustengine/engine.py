"""The TrustEngine loop: one polling cycle after the other.

Each cycle:
  1. the collectors read the new lines of every source;
  2. the normalizer turns them into events and attributes them to identities;
  3. the detector finds the facts;
  4. the evaluator applies the policy and decides the levels;
  5. the store saves facts, decisions and the state of every component,
     so a restart goes on from here;
  6. the administrator's requests are applied, if there are any;
  7. in active mode, the actuator makes OpenZiti match the levels.

On an archived run there is nothing to act on: the decisions are only recorded.

trustengine.live runs it on the lab. To run it on an archived run, from the repo root:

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
from trustengine.identities import Identities
from trustengine.normalizer import DEFAULT_DELAY, Normalizer
from trustengine.replay import DEFAULT_INTERVAL, load_identities
from trustengine.store import Store


# A stretch of the backlog with no event for this long is skipped: longer than
# every window of the policy, so nothing in it could change a decision.
QUIET_S = 600


class Engine:
    def __init__(self, logs_dir, identities, policy, store_path, delay=DEFAULT_DELAY,
                 management=None, actuator=None):
        """identities: an Identities, kept up to date by `management` if there is one.

        actuator: None to only observe.
        """
        self.identities = identities
        self.actuator = actuator
        self.management = management
        self.collectors = make_collectors(logs_dir)
        self.normalizer = Normalizer(identities.names, delay)
        self.detector = Detector(policy["detector"], identities.admins)
        self.evaluator = Evaluator(policy, identities.roles)
        self.store = Store(store_path)
        self.store.check_mode("observe" if actuator is None else "active")
        # Everything that has to survive a restart, by name.
        self.components = {c.source: c for c in self.collectors}
        if management is not None:
            self.components[management.source] = management
        if actuator is not None:
            self.components["actuator"] = actuator
        self.components |= {"identities": identities, "normalizer": self.normalizer,
                            "detector": self.detector, "evaluator": self.evaluator}

    def resume(self):
        """Restores the last checkpoint; returns its cycle time, or None if there is none."""
        return self.store.load_checkpoint(self.components)

    def read(self, now=None):
        """Reads what is new in every source; now: None in replay."""
        for c in self.collectors:
            self.normalizer.add(c.poll(), now)
        # After the logs: an identity named in them is then already in the list.
        if self.management is not None:
            self.normalizer.add(self.management.poll(now), now)

    def cycle(self, now):
        """One polling cycle at time `now`: returns (events, findings, decisions, alerts)."""
        self.read()
        return self.decide(now)

    def start(self, now):
        """First start ever: what is already in the logs is history.

        It only says which IP belongs to which identity: an old attack is not
        something that is happening now. A quarantine role on the controller is
        instead a decision still in force: those gateways start in quarantine.

        Returns those decisions. Nothing is saved if the controller could not be
        read, so that a restart is again a first start.
        """
        self.read(now)
        self.normalizer.release(now)
        if self.management is not None and self.management.error is not None:
            return []
        # After a `down -v` the old logs name identities that no longer exist:
        # still holding their IPs, they would make the new ones ambiguous.
        self.normalizer.correlator.forget_unknown()
        quarantine_role = self.evaluator.policy["actuator"]["quarantine_role"]
        decisions = [self.evaluator.adopt_quarantine(name, now)
                     for name, roles in sorted(self.identities.roles.items())
                     if quarantine_role in roles]
        decisions = [d for d in decisions if d is not None]
        self.store.save_cycle(now, [], self.evaluator.classify, decisions, self.components)
        return decisions

    def advance(self, last, now, interval):
        """Live: from the cycle at `last` to `now`; yields each cycle's time and result.

        Normally it is one cycle. After a stop, the backlog is gone through one
        interval at a time, as if the TrustEngine had been running: read all at
        once, events hours apart would look like they happened together.
        """
        self.read(now)
        while now - last > 1.5 * interval:
            waiting = self.normalizer.waiting
            next_event = min(waiting[0][0], now) if waiting else now
            last = next_event if next_event - last > QUIET_S else last + interval
            if last < now:
                yield last, self.decide(last)
        yield now, self.decide(now)

    def decide(self, now):
        events = self.normalizer.release(now)
        findings = self.detector.cycle(now, events)
        decisions, alerts = self.evaluator.cycle(now, findings)
        if self.actuator is not None:
            self.actuator.note(decisions, self.identities.names)
        self.store.save_cycle(now, findings, self.evaluator.classify, decisions, self.components)
        return events, findings, decisions, alerts

    def apply_requests(self, now):
        """Applies the restores asked through the admin interface.

        now: the cycle just finished. Returns the decisions and the refusals, as
        (identity, reason) pairs. Each request is closed in the same
        transaction as its decision: it is never applied twice.
        """
        decisions, refused = [], []
        for request_id, identity, level, note in self.store.pending_requests():
            current = self.evaluator.level_of(identity)
            try:
                # The administrator decided on what the page showed: a gateway
                # blocked in the meantime must not come out as if in quarantine.
                if current != level:
                    raise ValueError(f"{identity} is now {self.evaluator.level_name(current)}")
                decision = self.evaluator.restore(identity, now, note)
            except ValueError as e:
                self.store.refuse_request(request_id, now, str(e))
                refused.append((identity, str(e)))
                continue
            if self.actuator is not None:
                self.actuator.note([decision], self.identities.names)
            self.store.save_cycle(now, [], self.evaluator.classify, [decision], self.components,
                                  request_id=request_id)
            decisions.append(decision)
        return decisions, refused

    def act(self):
        """Applies the current levels to OpenZiti; returns the actions.

        Once per reading of the controller, after the last cycle: the levels
        passed through while catching up on a backlog are not applied.
        """
        if self.actuator is None:
            return []
        actions = self.actuator.act(self.evaluator.level_of, self.management.present)
        self.store.save_actions(actions)
        return actions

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
    engine = Engine(args.run_dir, Identities(load_identities(args.run_dir)), policy, args.state)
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
