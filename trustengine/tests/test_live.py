"""The live loop: first start, backlog after a stop, dates in the future."""

import contextlib
import io
import tempfile
import threading
import unittest
from pathlib import Path

from trustengine.engine import Engine
from trustengine.evaluator import load_policy
from trustengine.identities import Identities
from trustengine.live import run
from trustengine.normalizer import Normalizer
from trustengine.tests.test_normalizer import IP_A, NAMES, T0, modbus
from trustengine.tests.test_store import IDENTITIES, ZEEK_HEADER, lab_lines

POLICY = load_policy()


class FakeManagement:
    source = "management-api"

    def __init__(self, stop=None, polls=0, errors=0):
        self.stop, self.left, self.errors, self.error = stop, polls, errors, None

    def poll(self, now):
        self.errors, self.error = self.errors - 1, "down" if self.errors > 0 else None
        self.left -= 1
        if self.stop and self.left <= 0:
            self.stop.set()
        return []

    def to_state(self):
        return {}

    def from_state(self, state):
        pass


class Live(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.dir.joinpath("logs/controller").mkdir(parents=True)
        self.dir.joinpath("logs/zeek/run1").mkdir(parents=True)
        self.dir.joinpath("logs/zeek/run1/modbus.log").write_text(ZEEK_HEADER)

    def engine(self, name, management=None):
        engine = Engine(self.dir / "logs", Identities(IDENTITIES), POLICY, self.dir / name,
                        management=management)
        self.addCleanup(engine.close)
        return engine

    def write(self, after, until):
        for second, file, text in lab_lines():
            if after < second <= until:
                with open(self.dir / "logs" / file, "a") as f:
                    f.write(text)

    def decisions(self, engine, last, now):
        return [(d.new_level, at - T0) for at, (_, _, ds, _) in engine.advance(last, now, 10)
                for d in ds]

    def test_old_attack_is_not_evidence_at_the_first_start(self):
        self.write(0, 400)   # with writes from 202 on
        engine = self.engine("s")
        engine.start(T0 + 400)
        self.assertEqual(self.decisions(engine, T0 + 400, T0 + 410), [])
        # ...but the bindings are known.
        self.assertEqual(engine.normalizer.correlator.identities(IP_A), ["id-a"])

    def test_identities_of_a_deleted_lab_do_not_hold_their_ips(self):
        self.write(0, 100)   # logs of "id-a"; the new lab has the same gateway as "id-new"
        engine = Engine(self.dir / "logs", Identities({"id-new": IDENTITIES["id-a"]}), POLICY,
                        self.dir / "s")
        self.addCleanup(engine.close)
        engine.start(T0 + 100)
        engine.normalizer.correlator.login("id-new", IP_A, "L2")
        self.assertEqual(engine.normalizer.correlator.identities(IP_A), ["id-new"])

    def test_backlog_gives_the_same_decisions_as_running_all_along(self):
        self.write(0, 100)
        always, stopped = self.engine("always"), self.engine("stopped")
        for e in (always, stopped):
            e.start(T0 + 100)
        expected = []
        for t in range(100, 400, 10):
            self.write(t, t + 10)
            expected += self.decisions(always, T0 + t, T0 + t + 10)
        self.assertEqual([level for level, _ in expected], [2, 3])
        # The other one was stopped from 100 to 400 and reads everything at once.
        self.assertEqual(self.decisions(stopped, T0 + 100, T0 + 400), expected)

    def test_long_silence_is_skipped(self):
        self.write(0, 200)
        engine = self.engine("s")
        engine.start(T0 + 200)
        cycles = [at - T0 for at, _ in engine.advance(T0 + 200, T0 + 30 * 86400, 10)]
        self.assertLess(len(cycles), 5)
        self.assertEqual(cycles[-1], 30 * 86400)

    def test_loop_waits_for_the_api_and_goes_on_after_a_restart(self):
        for errors, expected in ((2, "first start"), (0, "going on from")):
            stop = threading.Event()
            engine = self.engine("s", FakeManagement(stop, polls=5, errors=errors))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                run(engine, POLICY, 0.01, stop)
            self.assertIn(expected, out.getvalue())
            self.assertEqual("not available: down" in out.getvalue(), errors > 0)


class Future(unittest.TestCase):
    def test_a_date_in_the_future_does_not_wait_forever(self):
        n = Normalizer(NAMES)
        n.add([modbus(30, IP_A), modbus(3600, IP_A)], now=T0)
        self.assertEqual(len(n.waiting), 1)
        self.assertEqual(n.discarded["zeek-modbus", "date in the future"], 1)


if __name__ == "__main__":
    unittest.main()
