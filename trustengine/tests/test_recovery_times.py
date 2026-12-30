"""analysis/recovery_times.py on a small run written by hand."""

import json
import tempfile
import unittest
from pathlib import Path

from analysis.recovery_times import analyse
from trustengine.actuator import Action
from trustengine.evaluator import Decision
from trustengine.store import Store
from trustengine.tests.test_run_times import T0, utc


class Recovery(unittest.TestCase):
    def write(self, extra=()):
        """gateway-a attacked at 100, restored at 200, attacked again at 900; ends at 1000."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        run = Path(tmp.name)
        (run / "runs").mkdir()
        g = {"gateway": "gateway-a"}
        with open(run / "runs" / "r.jsonl", "w") as f:
            for t, event, more in [(0, "run-start", {"dirty": "no"}), (100, "attack-start", g),
                                   (200, "restore-asked", g), (900, "attack-start", g),
                                   (1000, "run-end", {})]:
                f.write(json.dumps({"t": utc(T0 + t), "run": "r", "event": event, **more}) + "\n")
        for gateway in ("gateway-a", "gateway-b"):
            (run / "poller" / gateway).mkdir(parents=True)
            with open(run / "poller" / gateway / f"poller-{gateway}.log", "w") as f:
                for t in range(5, 1000, 10):
                    denied = gateway == "gateway-a" and (110 < t < 212 or t > 910)
                    f.write(f"{utc(T0 + t)} {gateway} read=1 post={'-' if denied else 201} 0ms\n")
        store = Store(run / "runs" / "r.sqlite")
        store.add_request(T0 + 200.2, "gateway-a", 2, "checked")
        decisions = [(108, "gateway-a", 0, 2, "hard"), (208, "gateway-a", 2, 1, "restored"),
                     (508, "gateway-a", 1, 0, "no soft signal"), (908, "gateway-a", 0, 2, "hard"), *extra]
        store.save_cycle(T0 + 208, [], None, [Decision(i, T0 + t, old, new, reason)
                                              for t, i, old, new, reason in decisions], {}, request_id=1)
        store.save_actions([Action(T0 + t, "gateway-a", f"role set to {role}") for t, role in
                            ((108.1, "quarantine"), (208.1, "gateway-access"), (908.1, "quarantine"))])
        store.close()
        return analyse(run)

    def test_attack_and_restore_times(self):
        r = self.write()
        self.assertEqual(r["problems"], [])
        times = [{k: round(v, 1) for k, v in a.items() if k not in ("gateway", "start", "restored")}
                 for a in r["attacks"]]
        self.assertEqual(times, [
            {"decision": 8, "denied": 15, "applied": 8, "access": 8.1, "trusted": 308, "sending": 15},
            {"decision": 8, "denied": 15}])

    def test_quiet_periods_are_apart_from_attacks_and_restores(self):
        before, after = self.write()["quiet"]
        self.assertEqual((before["failed"], after["failed"]), (0, 0))
        self.assertAlmostEqual(before["hours"] * 3600, 100, places=1)
        self.assertAlmostEqual(after["hours"] * 3600, 685, places=1)
        self.assertEqual(before["false_positives"] + after["false_positives"], [])

    def test_a_level_that_gets_worse_in_a_quiet_period_is_a_false_positive(self):
        before, after = self.write([(50, "gateway-b", 0, 1, "soft"), (700, "gateway-a", 0, 2, "hard")])["quiet"]
        self.assertEqual((len(before["false_positives"]), len(after["false_positives"])), (1, 1))


if __name__ == "__main__":
    unittest.main()
