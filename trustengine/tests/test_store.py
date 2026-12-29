"""State store, and going on after a restart, on hand-written logs.

The logs are written a few lines at a time, as the lab would, and the
TrustEngine is stopped and restarted from the store in the middle: it must
then produce exactly what an uninterrupted run produces.
"""

import json
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from trustengine.detector import Detector, Finding
from trustengine.engine import Engine
from trustengine.evaluator import Evaluator, load_policy
from trustengine.identities import Identities
from trustengine.store import Store

IDENTITIES = {"id-a": {"name": "gateway-a", "roles": ["gateway"], "admin": False}}
ROLES = {"gateway-a": ["gateway"]}
POLICY = load_policy()
T0 = 1767225600   # 2026-01-01T00:00:00Z
ZEEK_HEADER = ("#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p"
               "\ttid\tunit\tfunc\tpdu_type\texception\n")


def controller(second, namespace, event_type, **fields):
    ts = f"2026-01-01T00:{second // 60:02d}:{second % 60:09.6f}Z"
    return json.dumps({"timestamp": ts, "namespace": namespace, "event_type": event_type,
                       **fields}) + "\n"


def modbus(second, func="READ_HOLDING_REGISTERS", pdu="REQ"):
    return (f"{T0 + second:.6f}\tC1\t10.19.1.21\t40000\t10.19.1.30\t502\t1\t0\t{func}\t{pdu}\t-\n")


def lab_lines():
    """(second, file, line) of a gateway that logs in, polls, then writes."""
    lines = [(1, "controller/events.json",
              controller(1, "edge.apiSessions", "created", identity_id="id-a", id="L1", type="jwt",
                         ip_address="10.19.1.21:5000", token="SECRET")),
             (1, "controller/events.json",
              controller(1, "edge.sessions", "created", identity_id="id-a", id="S1",
                         api_session_id="L1", session_type="Dial", service_id="h", token="SECRET"))]
    for t in range(2, 400, 10):
        lines.append((t, "zeek/run1/modbus.log", modbus(t)))
        lines.append((t, "zeek/run1/modbus.log", modbus(t, pdu="RESP")))
        lines.append((t, "controller/events.json",
                      controller(t, "fabric.circuits", "created", circuit_id=f"c{t}",
                                 client_id="S1", service_id="h", tags={"clientId": "id-a"})))
        if t > 200 and t % 30 == 22:
            lines.append((t, "zeek/run1/modbus.log", modbus(t, "WRITE_SINGLE_REGISTER")))
    return lines


class Restart(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def live(self, name, restart_after=None):
        """Writes the lab's lines cycle by cycle; returns everything produced."""
        logs = self.dir / name / "logs"
        store_path = self.dir / name / "state.sqlite"
        logs.joinpath("controller").mkdir(parents=True)
        logs.joinpath("zeek/run1").mkdir(parents=True)
        logs.joinpath("zeek/run1/modbus.log").write_text(ZEEK_HEADER)
        lines = lab_lines()
        engine, out = Engine(logs, Identities(IDENTITIES), POLICY, store_path), []
        for now in range(10, 450, 10):
            for second, file, text in lines:
                if now - 10 < second <= now:
                    with open(logs / file, "a") as f:
                        f.write(text)
            out.append(engine.cycle(T0 + now)[:3])
            if now == restart_after:
                engine.close()
                # A new process: nothing in memory.
                engine = Engine(logs, Identities(IDENTITIES), POLICY, store_path)
                self.assertEqual(engine.resume(), T0 + now)
        engine.close()
        return out, store_path

    def test_restarted_run_equals_uninterrupted_run(self):
        whole, _ = self.live("whole")
        # Restarts before the login is released, between cycles, and in quarantine.
        for restart in (10, 150, 250):
            with self.subTest(restart=restart):
                self.assertEqual(self.live(f"restart-{restart}", restart)[0], whole)

    def test_history_is_stored(self):
        out, path = self.live("history")
        store = Store(path)
        self.addCleanup(store.close)
        self.assertEqual(store.levels()["gateway-a"][0], 3)   # writes go on: blocked
        self.assertEqual([(old, new) for _, _, old, new, _ in store.decisions()], [(0, 2), (2, 3)])
        # These logs have no osquery at all, which is a soft signal.
        facts = set(store.db.execute("SELECT kind, class FROM findings"))
        self.assertEqual(facts, {("modbus_write", "hard"), ("osquery_missing", "soft")})

    def test_a_lasting_fact_is_one_row(self):
        fact = Finding("rhythm", "gateway-a", 10, 5, 9, 10, "observed", ("f:1",), {"reads": 10})
        path = self.dir / "rows.sqlite"
        for now in (10, 20, 30, 50, 60):   # at 40 it is not there
            # A new Store each time: a restart does not split the row.
            store = Store(path)
            if now == 50:
                store.save_cycle(40, [], None, [], {"detector": Detector(POLICY["detector"])})
            store.save_cycle(now, [replace(fact, cycle=now)], lambda f: "soft", [],
                             {"detector": Detector(POLICY["detector"])})
            rows = list(store.db.execute("SELECT cycle, last_cycle, cycles FROM findings"))
            store.close()
        self.assertEqual(rows, [(10, 30, 3), (50, 60, 2)])

    def test_no_session_token_in_the_store(self):
        _, path = self.live("tokens", restart_after=10)
        self.assertNotIn(b"SECRET", path.read_bytes())


class Checkpoint(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "state.sqlite"

    def test_new_store_has_no_checkpoint(self):
        store = Store(self.path)
        self.addCleanup(store.close)
        self.assertIsNone(store.load_checkpoint({"detector": Detector(POLICY["detector"])}))

    def test_checkpoint_of_other_components_is_refused(self):
        store = Store(self.path)
        self.addCleanup(store.close)
        store.save_cycle(10, [], None, [], {"detector": Detector(POLICY["detector"])})
        with self.assertRaises(ValueError):
            store.load_checkpoint({"detector": Detector(POLICY["detector"]),
                                   "evaluator": Evaluator(POLICY, ROLES)})

    def test_a_failed_cycle_writes_nothing(self):
        class Broken:
            def to_state(self):
                raise RuntimeError("crash while saving")

        store = Store(self.path)
        self.addCleanup(store.close)
        with self.assertRaises(RuntimeError):
            store.save_cycle(10, [], None, [], {"detector": Detector(POLICY["detector"]),
                                                "broken": Broken()})
        self.assertEqual(list(sqlite3.connect(self.path).execute("SELECT * FROM checkpoint")), [])


if __name__ == "__main__":
    unittest.main()
