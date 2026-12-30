"""Evaluator on hand-written facts.

No archived run contains combined evidence, a release from quarantine or a
suspect that clears: those rules are tested here only, on facts built by hand.
"""

import json
import tempfile
import unittest
from pathlib import Path

from trustengine.detector import Finding
from trustengine.evaluator import DEFAULT_POLICY, Evaluator, load_policy
from trustengine.events import DECLARED, OBSERVED

POLICY = load_policy()
ROLES = {"gateway-a": ["gateway"], "gateway-b": ["gateway"], "Default Admin": []}
TRUSTED, SUSPECT, QUARANTINE, BLOCKED = range(4)


def fact(kind, cycle, identity="gateway-a", trust=OBSERVED, ts=None):
    ts = cycle - 5 if ts is None else ts
    return Finding(kind, identity, cycle, ts, ts, 1, trust, (f"test:{cycle:g}",))


def run(facts_per_cycle, cycles, evaluator=None):
    """facts_per_cycle: cycle time -> facts. Returns the decisions."""
    evaluator = evaluator or Evaluator(POLICY, ROLES)
    decisions = []
    for now in cycles:
        decisions += evaluator.cycle(now, facts_per_cycle.get(now, []))[0]
    return decisions


def levels(decisions):
    return [(d.cycle, d.new_level) for d in decisions]


CYCLES = range(10, 1210, 10)


class Hard(unittest.TestCase):
    def test_one_hard_fact_is_quarantine(self):
        d = run({50: [fact("modbus_write", 50), fact("rhythm", 50)]}, CYCLES)
        self.assertEqual(levels(d), [(50, QUARANTINE)])
        self.assertIn("confirmed by soft signals: rhythm", d[0].reason)

    def test_hard_kind_on_declared_data_is_only_soft(self):
        d = run({50: [fact("modbus_write", 50, trust=DECLARED)]}, CYCLES)
        self.assertEqual(levels(d)[0], (50, SUSPECT))

    def test_hard_evidence_that_goes_on_is_blocked(self):
        # A write every 30 s: quarantine at the first, blocked 60 s after the
        # first write that follows it.
        facts = {t: [fact("modbus_write", t)] for t in range(50, 400, 30)}
        self.assertEqual(levels(run(facts, CYCLES)), [(50, QUARANTINE), (140, BLOCKED)])

    def test_block_does_not_depend_on_the_jitter_of_the_cycles(self):
        # New hard evidence six cycles apart, a hair less than 60 s.
        cycles = [50, 80, 109.9998, 139.9998]
        facts = {t: [fact("modbus_write", t)] for t in cycles}
        self.assertEqual(levels(run(facts, cycles)), [(50, QUARANTINE), (139.9998, BLOCKED)])

    def test_facts_still_count_after_the_role_became_quarantine(self):
        roles = {"gateway-a": ["gateway"]}
        evaluator = Evaluator(POLICY, roles)
        run({50: [fact("modbus_write", 50)]}, [50], evaluator)
        roles["gateway-a"] = ["gateway", "quarantine"] # what the actuator does
        facts = {t: [fact("modbus_write", t)] for t in (60, 120)}
        self.assertEqual(levels(run(facts, [60, 120], evaluator)), [(120, BLOCKED)])

    def test_a_single_burst_is_not_enough(self):
        facts = {t: [fact("modbus_write", t)] for t in (50, 60, 70, 80)}
        self.assertEqual(levels(run(facts, CYCLES)), [(50, QUARANTINE)])

    def test_waiting_between_actions_does_not_escape_the_block(self):
        # One write every 5 minutes after the quarantine.
        facts = {t: [fact("modbus_write", t)] for t in (50, 300, 600)}
        self.assertEqual(levels(run(facts, CYCLES)), [(50, QUARANTINE), (600, BLOCKED)])


class Soft(unittest.TestCase):
    def test_soft_signal_is_suspect_then_trusted_again(self):
        facts = {t: [fact("rhythm", t)] for t in (50, 60)}
        # Last signal at 60, trusted again 300 s later.
        self.assertEqual(levels(run(facts, CYCLES)), [(50, SUSPECT), (360, TRUSTED)])

    def test_soft_signals_never_block(self):
        facts = {t: [fact("rhythm", t)] for t in CYCLES}
        self.assertEqual(levels(run(facts, CYCLES)), [(10, SUSPECT)])


class Combined(unittest.TestCase):
    def two_signals(self, cycles, second="second_modbus_connection", trust=OBSERVED):
        return {t: [fact("rhythm", t, trust=trust), fact(second, t, trust=trust)] for t in cycles}

    def test_two_lasting_signals_are_quarantine(self):
        d = run(self.two_signals(range(50, 400, 10)), CYCLES)
        self.assertEqual(levels(d), [(50, SUSPECT), (70, QUARANTINE)])
        self.assertIn("combined evidence", d[1].reason)

    def test_two_short_signals_are_only_suspect(self):
        # A poller restart: both signals for two cycles.
        d = run(self.two_signals([50, 60]), CYCLES)
        self.assertEqual(levels(d), [(50, SUSPECT), (360, TRUSTED)])

    def test_signals_must_be_consecutive(self):
        d = run(self.two_signals([50, 60, 80, 90, 110, 120]), CYCLES)
        self.assertNotIn(QUARANTINE, [lvl for _, lvl in levels(d)])

    def test_same_signal_twice_is_not_combined(self):
        facts = {t: [fact("rhythm", t), fact("rhythm", t)] for t in range(50, 400, 10)}
        self.assertEqual(levels(run(facts, CYCLES)), [(50, SUSPECT), (690, TRUSTED)])

    def test_two_declared_signals_are_not_combined(self):
        policy = load_policy()
        policy["facts"]["osquery_says_other"] = "soft"   # a second declared signal, made up
        facts = {t: [fact("osquery_missing", t, trust=DECLARED),
                     fact("osquery_says_other", t, trust=DECLARED)] for t in range(50, 400, 10)}
        self.assertEqual(levels(run(facts, CYCLES, Evaluator(policy, ROLES))),
                         [(50, SUSPECT), (690, TRUSTED)])

    def test_one_declared_and_one_observed_are_combined(self):
        facts = {t: [fact("osquery_missing", t, trust=DECLARED), fact("rhythm", t)]
                 for t in range(50, 400, 10)}
        self.assertEqual(levels(run(facts, CYCLES))[1], (70, QUARANTINE))

    def test_combined_evidence_never_blocks(self):
        # Soft signals go on for 20 minutes after the quarantine.
        self.assertEqual(levels(run(self.two_signals(CYCLES), CYCLES))[-1], (30, QUARANTINE))


class ScopeAndAlerts(unittest.TestCase):
    def test_admin_gets_no_level(self):
        facts = {50: [fact("cloned_identity", 50, identity="Default Admin")]}
        self.assertEqual(run(facts, CYCLES), [])

    def test_alerts_are_returned_not_levelled(self):
        unknown = Finding("unattributed_modbus", None, 50, 45, 45, 1, OBSERVED)
        decisions, alerts = Evaluator(POLICY, ROLES).cycle(50, [unknown])
        self.assertEqual((decisions, alerts), ([], [unknown]))

    def test_bad_policy_is_refused(self):
        text = DEFAULT_POLICY.read_text().replace('rhythm = "soft"', 'rhythm = "very soft"')
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "policy.toml")
            path.write_text(text)
            with self.assertRaises(ValueError):
                load_policy(path)


class Restore(unittest.TestCase):
    def test_quarantine_back_to_suspect_then_trusted(self):
        e = Evaluator(POLICY, ROLES)
        run({50: [fact("modbus_write", 50)]}, range(10, 110, 10), e)
        d = e.restore("gateway-a", 100, "gateway checked")
        self.assertEqual((d.old_level, d.new_level), (QUARANTINE, SUSPECT))
        self.assertEqual(levels(run({}, range(110, 500, 10), e)), [(400, TRUSTED)])

    def test_nothing_to_restore(self):
        e = Evaluator(POLICY, ROLES)
        run({}, CYCLES, e)
        with self.assertRaises(ValueError):
            e.restore("gateway-a", 100, "")


class SavedState(unittest.TestCase):
    def test_restored_evaluator_goes_on_the_same_way(self):
        facts = {t: [fact("modbus_write", t)] for t in range(50, 400, 30)}
        facts |= {t: [fact("rhythm", t, identity="gateway-b")] for t in range(40, 80, 10)}
        whole = run(facts, CYCLES)
        first = Evaluator(POLICY, ROLES)
        part = run(facts, range(10, 100, 10), first)
        second = Evaluator(POLICY, ROLES)
        second.from_state(json.loads(json.dumps(first.to_state())))
        self.assertEqual(part + run(facts, range(100, 1210, 10), second), whole)


if __name__ == "__main__":
    unittest.main()
