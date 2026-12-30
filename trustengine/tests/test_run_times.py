"""analysis/run_times.py on small runs written by hand."""

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from analysis.run_times import analyse
from trustengine.actuator import Action
from trustengine.evaluator import Decision
from trustengine.store import Store

T0 = 1_800_000_000.0   # start of the run; the attack starts 100 s later


def utc(t):
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="milliseconds")[:-6] + "Z"


class RunTimes(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def write(self, scenario, target, decisions, actions=(), denied_from=None, silent=(0, 0)):
        """A run of 400 s, attack from 100 to 300; times are seconds from its start."""
        runs = self.dir / "runs"
        runs.mkdir(exist_ok=True)
        events = [(0, "run-start", {"scenario": scenario, "target": target, "dirty": "no"}),
                  (100, "phase-start", {"phase": "attack"}), (100, "action", {}),
                  (300, "phase-end", {"phase": "attack"}), (400, "run-end", {})]
        with open(runs / "r.jsonl", "w") as f:
            for t, event, more in events:
                f.write(json.dumps({"t": utc(T0 + t), "run": "r", "event": event, **more}) + "\n")
        for g in ("gateway-a", "gateway-b"):
            path = self.dir / "poller" / g
            path.mkdir(parents=True)
            with open(path / f"poller-{g}.log", "w") as f:
                for t in range(5, 400, 10):
                    if g == "gateway-b" and silent[0] <= t < silent[1]:
                        continue
                    lost = g == target and denied_from is not None and t >= denied_from
                    result = "post=- 500ms post failed: ConnectionError" if lost else "post=201 500ms"
                    f.write(f"{utc(T0 + t + 0.5)} {g} read=1 {result}\n")
        store = Store(runs / "r.sqlite")
        store.save_cycle(T0 + 400, [], None,
                         [Decision(i, T0 + t, old, new, reason, findings)
                          for t, i, old, new, reason, findings in decisions], {})
        store.save_actions([Action(T0 + t, i, a) for t, i, a in actions])
        store.close()

    def writes(self, **kwargs):
        evidence = ({"kind": "modbus_write", "first_ts": T0 + 104},)
        self.write("write-separate-process", "gateway-a",
                   [(110, "gateway-a", 0, 2, "hard evidence: modbus_write x1", evidence),
                    (200, "gateway-a", 2, 3, "new hard evidence", ())],
                   [(110.1, "gateway-a", "role set to quarantine")], **kwargs)
        return analyse(self.dir)

    def test_times_from_the_start_of_the_attack(self):
        r = self.writes(denied_from=115)
        self.assertEqual((r["problems"], r["false_positives"], r["late"]), ([], [], 0))
        for step, expected in {"evidence": 4, "decision": 10, "action": 10.1, "denied": 15,
                               "block": 100}.items():
            self.assertAlmostEqual(r[step], expected, places=2)

    def test_sends_granted_after_the_action_are_counted(self):
        r = self.writes(denied_from=135)
        self.assertEqual(r["late"], 2)
        self.assertAlmostEqual(r["denied"], 35, places=2)

    def test_a_clone_that_never_had_access_has_none_to_lose(self):
        # Its sends fail from the start: the first denied one is the gateway's.
        (self.dir / "runs").mkdir()
        with open(self.dir / "runs" / "r.clone-poller.log", "w") as f:
            for t in (105, 111, 114):
                f.write(f"{utc(T0 + t)} gateway-a read=1 post=- 10ms post failed: ConnectionError\n")
        r = self.writes(denied_from=115)
        self.assertAlmostEqual(r["denied"], 15, places=2)
        self.assertEqual(r["stolen"], 0)

    def test_access_never_lost_is_a_problem(self):
        self.assertIn("no send was denied", self.writes()["problems"])

    def test_other_gateway_or_other_time_is_a_false_positive(self):
        self.write("fake-poller", "gateway-a",
                   [(50, "gateway-a", 0, 1, "soft signals: x", ()),
                    (150, "gateway-b", 0, 1, "soft signals: x", ()),
                    (350, "gateway-b", 1, 0, "no soft signal", ())])
        r = analyse(self.dir)
        self.assertEqual(len(r["false_positives"]), 2)
        self.assertIn("suspect, expected quarantine", r["problems"])

    def test_any_change_in_a_control_run_is_a_false_positive(self):
        self.write("control", "none", [(150, "gateway-a", 0, 1, "soft signals: x", ())])
        r = analyse(self.dir)
        self.assertEqual(len(r["false_positives"]), 1)
        self.assertAlmostEqual(r["healthy_hours"], 800 / 3600)

    def test_a_pause_of_the_lab_is_a_problem(self):
        self.write("control", "none", [], silent=(200, 260))
        self.assertIn("did the lab stop?", analyse(self.dir)["problems"][0])


if __name__ == "__main__":
    unittest.main()
