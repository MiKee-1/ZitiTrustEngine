"""Evaluator: the policy engine.

Given the current level of each identity and the facts of a cycle, it applies
the policy and returns the decisions, each with its reason. It reads nothing
and changes nothing outside itself: saving the decisions and acting on them
is someone else's job.

The rules (levels and thresholds come from policy.toml):
  - hard evidence: straight to quarantine; the soft signals present are added
    to the reason as confirmation;
  - combined evidence (two soft signals of different kinds, at least one of
    them from observed sources only, both present for `combined_cycles`
    consecutive cycles): quarantine, never more;
  - other soft signals: suspect; back to trusted after `suspect_clear_s`
    without any;
  - in quarantine, only hard evidence found after it counts: a cycle with
    new hard evidence, then another one at least `block_after_s` later
    (however much later), and it is blocked;
  - quarantine and block are never left automatically: see restore().
"""

import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path

from trustengine.events import OBSERVED

DEFAULT_POLICY = Path(__file__).with_name("policy.toml")
CLASSES = {"hard", "soft", "alert", "ignore"}
ACTIONS = {"none", "quarantine", "delete"}


def load_policy(path=DEFAULT_POLICY):
    """Reads the policy and checks what the code relies on."""
    with open(path, "rb") as f:
        policy = tomllib.load(f)
    levels = policy["levels"]
    for level in levels:
        if level["action"] not in ACTIONS:
            raise ValueError(f"level {level['name']!r}: action {level['action']!r} "
                             f"is not one of {sorted(ACTIONS)}")
    # A gateway would leave the scope, and never be watched again, with its access.
    if set(policy["actuator"].values()) & set(policy["scope"]["roles"]):
        raise ValueError("the roles of the scope cannot be those the actuator swaps")
    for rule, level in policy["rules"].items():
        if not 0 <= level < len(levels):
            raise ValueError(f"rule {rule!r}: no level {level}")
    for fact, cls in policy["facts"].items():
        if cls not in CLASSES:
            raise ValueError(f"fact {fact!r}: class {cls!r} is not one of {sorted(CLASSES)}")
    return policy


@dataclass(frozen=True)
class Decision:
    identity: str
    cycle: float
    old_level: int
    new_level: int
    reason: str
    findings: tuple = ()      # the facts behind it, as dicts

    def to_dict(self):
        return asdict(self)


@dataclass
class Standing:
    """What the evaluator remembers about one identity."""
    level: int = 0
    since: float | None = None              # when the current level started
    quarantine_cycle: float | None = None   # cycle that decided the quarantine
    new_hard_cycle: float | None = None     # first cycle with hard evidence after the quarantine
    last_soft: float | None = None          # last cycle with a soft signal
    streaks: dict = field(default_factory=dict)   # soft kind -> consecutive cycles


class Evaluator:
    def __init__(self, policy, roles):
        self.policy = policy
        self.roles = roles         # identity name -> its role attributes
        self.standing = {}         # identity name -> Standing

    def in_scope(self, identity):
        return bool(set(self.roles.get(identity, ())) & set(self.policy["scope"]["roles"]))

    def level_of(self, identity):
        return self.standing[identity].level if identity in self.standing else 0

    def level_name(self, level):
        return self.policy["levels"][level]["name"]

    def classify(self, finding):
        cls = self.policy["facts"].get(finding.kind, "ignore")
        # Hard evidence must rest on observed sources only.
        if cls == "hard" and finding.trust != OBSERVED:
            return "soft"
        return cls

    def cycle(self, now, findings):
        """Returns (decisions, alerts) for one cycle."""
        alerts = [f for f in findings if self.classify(f) == "alert"]
        per_identity = {}
        for f in findings:
            if f.identity is not None and self.in_scope(f.identity):
                per_identity.setdefault(f.identity, []).append(f)
        decisions = []
        # Every identity in scope is evaluated, also without facts: streaks
        # end and a suspect may be cleared.
        for identity in sorted(set(per_identity) | set(self.standing)):
            decision = self.evaluate(identity, now, per_identity.get(identity, []))
            if decision is not None:
                decisions.append(decision)
        return decisions, alerts

    def evaluate(self, identity, now, findings):
        s = self.standing.setdefault(identity, Standing(since=now))
        rules, cfg = self.policy["rules"], self.policy["evaluator"]
        hard = [f for f in findings if self.classify(f) == "hard"]
        soft = [f for f in findings if self.classify(f) == "soft"]

        # Consecutive cycles of each soft signal.
        kinds = {f.kind for f in soft}
        s.streaks = {k: s.streaks.get(k, 0) + 1 for k in kinds}
        if soft:
            s.last_soft = now

        def change(level, reason, used):
            old, s.level, s.since = s.level, level, now
            if level == rules["hard"] or level == rules["combined"]:
                s.quarantine_cycle, s.new_hard_cycle = now, None
            return Decision(identity, now, old, level, reason, tuple(f.to_dict() for f in used))

        if s.level == rules["repeated_hard"]:
            return None   # blocked: only a new enrollment brings it back

        if s.level >= min(rules["hard"], rules["combined"]):
            # In quarantine. Events come out in time order, so facts of a
            # later cycle happened after those that caused the quarantine:
            # any hard one here is new.
            if not hard:
                return None
            # Measured on the cycles, the TrustEngine's own clock, not on the
            # event times, which the attacker decides. No reset after a pause:
            # a healthy gateway never gives hard evidence, so an attacker who
            # waits between two actions must not escape the block.
            if s.new_hard_cycle is None:
                s.new_hard_cycle = now
                return None
            if now - s.new_hard_cycle >= cfg["block_after_s"]:
                return change(rules["repeated_hard"],
                              f"new hard evidence in quarantine again {now - s.new_hard_cycle:.0f} s "
                              f"after the first: {describe(hard)}", hard)
            return None

        if hard:
            reason = f"hard evidence: {describe(hard)}"
            if soft:
                reason += f"; confirmed by soft signals: {describe(soft)}"
            return change(rules["hard"], reason, hard + soft)

        pair = self.combined(soft, s.streaks)
        if pair:
            return change(rules["combined"],
                          f"combined evidence, {cfg['combined_cycles']}+ cycles: {describe(pair)}", pair)

        if soft and s.level < rules["soft"]:
            return change(rules["soft"], f"soft signals: {describe(soft)}", soft)

        if (s.level == rules["soft"] and not soft
                and now - s.last_soft >= cfg["suspect_clear_s"]):
            return change(0, f"no soft signal for {now - s.last_soft:.0f} s", [])
        return None

    def combined(self, soft, streaks):
        """Two soft signals that form combined evidence, or None."""
        lasting = [f for f in soft if streaks[f.kind] >= self.policy["evaluator"]["combined_cycles"]]
        for i, a in enumerate(lasting):
            for b in lasting[i + 1:]:
                # Different kinds, and not both resting on what the gateway declares.
                if a.kind != b.kind and OBSERVED in (a.trust, b.trust):
                    return [a, b]
        return None

    def adopt_quarantine(self, identity, now):
        """At the first start ever: an identity found with the quarantine role.

        Someone decided it before this state existed (the old state was lost):
        starting from "trusted" would give the access back. None if the policy
        has no level for it.
        """
        for level, l in enumerate(self.policy["levels"]):
            if l["action"] == "quarantine":
                self.standing[identity] = Standing(level=level, since=now, quarantine_cycle=now)
                return Decision(identity, now, 0, level,
                                "already in quarantine on the controller at the first start")
        return None

    def restore(self, identity, now, note):
        """The administrator's way out: quarantine -> suspect, blocked -> trusted.

        A blocked identity has been deleted: "trusted" is for the new one that
        takes its name.
        """
        s = self.standing.get(identity, Standing())
        rules = self.policy["rules"]
        if s.level == rules["repeated_hard"]:
            level = 0
        elif s.level >= min(rules["hard"], rules["combined"]):
            level = rules["soft"]
        else:
            raise ValueError(f"{identity} is {self.level_name(s.level)}: nothing to restore")
        old = s.level
        self.standing[identity] = Standing(level=level, since=now, last_soft=now)
        return Decision(identity, now, old, level, f"restored by the administrator: {note}")

    # --- saving and restoring ---

    def to_state(self):
        return {name: asdict(s) for name, s in self.standing.items()}

    def from_state(self, state):
        self.standing = {name: Standing(**s) for name, s in state.items()}


def describe(findings):
    """"modbus_write x1 (zeek/x/modbus.log:12), rhythm x14 (...)"."""
    return ", ".join(f"{f.kind} x{f.count} ({f.origins[0] if f.origins else '-'})" for f in findings)
