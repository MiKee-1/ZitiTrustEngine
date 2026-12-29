"""Actuator against a controller kept in memory: what it changes, and when it tries again."""

import tempfile
import unittest
from pathlib import Path

from trustengine.actuator import Actuator
from trustengine.engine import Engine
from trustengine.evaluator import Decision, load_policy
from trustengine.identities import Identities
from trustengine.tests.test_store import T0, ZEEK_HEADER, lab_lines

POLICY = load_policy()
TRUSTED, SUSPECT, QUARANTINE, BLOCKED = range(4)


class FakeController:
    """Stands for both the client and the collector's view of the controller."""
    source = "management-api"

    def __init__(self):
        self.identities = {
            "id-a": {"name": "gateway-a", "roles": ["site-1", "gateway", "gateway-access"], "admin": False},
            "id-b": {"name": "gateway-b", "roles": ["gateway", "gateway-access"], "admin": False},
            "id-h": {"name": "ziti-host", "roles": ["historian-host"], "admin": False},
            "id-0": {"name": "Default Admin", "roles": [], "admin": True}}
        self.circuits = {}       # circuit id -> identity id
        self.calls = []
        self.broken = set()      # names of the calls that fail
        self.error, self.present = None, None

    def call(self, name, *args):
        if name in self.broken:
            raise OSError("no answer")
        self.calls.append((name, *args))

    def set_roles(self, identity_id, roles):
        self.call("set_roles", identity_id, roles)
        self.identities[identity_id] = {**self.identities[identity_id], "roles": roles}

    def open_circuits(self, identity_id):
        if "open_circuits" in self.broken:
            raise OSError("no answer")
        return [c for c, i in self.circuits.items() if i == identity_id]

    def close_circuit(self, circuit):
        self.call("close_circuit", circuit)
        del self.circuits[circuit]

    def delete_identity(self, identity_id):
        self.call("delete_identity", identity_id)
        del self.identities[identity_id]

    def create_identity(self, name, roles):
        self.call("create_identity", name, roles)
        self.identities[f"new-{name}"] = {"name": name, "roles": roles, "admin": False}

    # --- as a collector ---

    def poll(self, now):
        self.present = dict(self.identities)
        return []

    def to_state(self):
        return {}

    def from_state(self, state):
        pass


class ActuatorTest(unittest.TestCase):
    def setUp(self):
        self.c = FakeController()
        self.actuator = Actuator(self.c, POLICY)
        self.levels = {}

    def decide(self, name, level):
        names = {i: v["name"] for i, v in self.c.identities.items()}
        self.actuator.note([Decision(name, 0, self.levels.get(name, 0), level, "")], names)
        self.levels[name] = level

    def act(self):
        self.c.calls.clear()
        self.c.poll(0)
        return self.actuator.act(lambda name: self.levels.get(name, 0), self.c.present)

    def test_nothing_to_do(self):
        self.decide("gateway-a", SUSPECT)
        self.assertEqual((self.act(), self.c.calls), ([], []))

    def test_quarantine_changes_the_role_then_closes_the_circuits(self):
        self.c.circuits = {"c1": "id-a", "c2": "id-b"}
        self.decide("gateway-a", QUARANTINE)
        self.act()
        self.assertEqual(self.c.calls, [("set_roles", "id-a", ["site-1", "gateway", "quarantine"]),
                                        ("close_circuit", "c1")])
        self.assertEqual(self.act(), [])   # next cycle: it worked

    def test_quarantine_undone_by_someone_else_is_done_again(self):
        self.decide("gateway-a", QUARANTINE)
        self.act()
        self.c.identities["id-a"]["roles"] = ["gateway", "gateway-access"]
        self.act()
        self.assertEqual(self.c.calls, [("set_roles", "id-a", ["gateway", "quarantine"])])

    def test_restored_gateway_gets_its_role_back(self):
        self.decide("gateway-a", QUARANTINE)
        self.act()
        self.decide("gateway-a", SUSPECT)
        self.act()
        self.assertEqual(self.c.calls, [("set_roles", "id-a", ["site-1", "gateway", "gateway-access"])])

    def test_failed_action_is_reported_and_tried_again(self):
        self.c.circuits = {"c1": "id-a"}
        self.c.broken = {"set_roles"}
        self.decide("gateway-a", QUARANTINE)
        failed, closed = self.act()
        self.assertIn("no answer", failed.error)
        self.assertIsNone(closed.error)    # the other calls are made all the same
        self.c.broken = set()
        self.act()
        self.assertEqual(self.c.identities["id-a"]["roles"], ["site-1", "gateway", "quarantine"])

    def test_block_deletes_the_identity_and_closes_its_circuits(self):
        self.c.circuits = {"c1": "id-a"}
        self.decide("gateway-a", BLOCKED)
        self.act()
        self.assertEqual(self.c.calls, [("delete_identity", "id-a"), ("close_circuit", "c1")])
        self.c.circuits = {"c9": "id-a"}   # one more, after the identity is gone
        self.act()
        self.assertEqual(self.c.calls, [("close_circuit", "c9")])

    def test_new_identity_of_a_blocked_gateway_waits_in_quarantine(self):
        self.decide("gateway-a", BLOCKED)
        self.act()
        self.c.identities["id-a2"] = {"name": "gateway-a", "roles": ["gateway"], "admin": False}
        self.act()
        self.assertEqual(self.c.calls, [("set_roles", "id-a2", ["gateway", "quarantine"])])
        self.assertEqual((self.act(), self.c.calls), ([], []))
        self.decide("gateway-a", TRUSTED)   # restored after the enrollment
        self.act()
        self.assertEqual(self.c.calls, [("set_roles", "id-a2", ["gateway", "gateway-access"])])

    def test_old_identity_is_deleted_even_if_restored_before(self):
        self.c.broken = {"delete_identity"}
        self.decide("gateway-a", BLOCKED)
        self.act()
        self.decide("gateway-a", TRUSTED)
        self.act()
        self.assertIn("id-a", self.c.identities)
        self.c.broken = set()
        self.act()
        self.assertEqual(self.c.calls, [("delete_identity", "id-a")])
        self.act()                          # gone: now the new one can be created
        self.assertEqual(self.c.calls, [("create_identity", "gateway-a", ["gateway"])])
        self.act()                          # seen: only now it gets the access
        self.assertEqual(self.c.calls, [("set_roles", "new-gateway-a", ["gateway", "gateway-access"])])
        self.assertEqual(self.act(), [])
        self.assertEqual(self.actuator.blocked, {})

    def test_new_identity_not_created_is_tried_again(self):
        self.decide("gateway-a", BLOCKED)
        self.act()
        self.decide("gateway-a", TRUSTED)
        self.c.broken = {"create_identity"}
        [failed] = self.act()
        self.assertIn("no answer", failed.error)
        self.c.broken = set()
        self.act()
        self.assertEqual(self.c.calls, [("create_identity", "gateway-a", ["gateway"])])

    def test_no_action_when_the_controller_could_not_be_read(self):
        self.decide("gateway-a", BLOCKED)
        self.assertEqual(self.actuator.act(self.levels.get, None), [])
        self.assertEqual(self.c.calls, [])


class WithTheEngine(unittest.TestCase):
    """The gateway of test_store: writes from 202 s on, quarantine and then block."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        for d in ("controller", "zeek/run1"):
            self.dir.joinpath("logs", d).mkdir(parents=True)
        self.dir.joinpath("logs/zeek/run1/modbus.log").write_text(ZEEK_HEADER)
        self.c = FakeController()

    def engine(self, active=True):
        engine = Engine(self.dir / "logs", Identities(self.c.identities), POLICY, self.dir / "s",
                        management=self.c, actuator=Actuator(self.c, POLICY) if active else None)
        self.addCleanup(engine.close)
        return engine

    def cycles(self, engine, start, stop, act=True):
        for now in range(start, stop, 10):
            for second, file, text in lab_lines():
                if now - 10 < second <= now:
                    with open(self.dir / "logs" / file, "a") as f:
                        f.write(text)
            engine.cycle(T0 + now)
            if act:
                engine.act()

    def test_from_the_logs_to_the_controller(self):
        engine = self.engine()
        self.cycles(engine, 10, 200)
        self.assertEqual(self.c.calls, [])
        self.cycles(engine, 200, 450)
        self.assertEqual(self.c.calls, [("set_roles", "id-a", ["site-1", "gateway", "quarantine"]),
                                        ("delete_identity", "id-a")])
        actions = [a for a, in engine.store.db.execute("SELECT action FROM actions")]
        self.assertEqual(actions, ["role set to quarantine", "identity deleted"])

    def test_action_missed_because_of_a_stop_is_done_after_the_restart(self):
        engine = self.engine()
        self.cycles(engine, 10, 450, act=False)   # decided and saved, never applied
        engine.close()
        self.assertEqual(self.c.calls, [])
        restarted = self.engine()
        restarted.resume()
        self.cycles(restarted, 450, 460)
        self.assertEqual(self.c.calls, [("delete_identity", "id-a")])

    def test_restore_request_after_a_block(self):
        engine = self.engine()
        self.cycles(engine, 10, 400)
        engine.store.add_request(0, "gateway-a", QUARANTINE, "seen before the block")
        engine.store.add_request(0, "gateway-a", BLOCKED, "certificate changed")
        engine.store.add_request(0, "gateway-b", TRUSTED, "")
        [decision], refused = engine.apply_requests(T0 + 390)
        self.assertEqual((decision.old_level, decision.new_level), (BLOCKED, TRUSTED))
        self.assertEqual(refused, [("gateway-a", "gateway-a is now blocked"),
                                   ("gateway-b", "gateway-b is trusted: nothing to restore")])
        self.assertEqual(engine.apply_requests(T0 + 390), ([], []))   # each one only once
        self.c.calls.clear()
        self.c.poll(0)
        engine.act()
        self.assertEqual(self.c.calls, [("create_identity", "gateway-a", ["gateway"])])
        outcomes = [o for o, in engine.store.db.execute("SELECT outcome FROM requests ORDER BY id")]
        self.assertEqual(outcomes, ["refused: gateway-a is now blocked", "applied",
                                    "refused: gateway-b is trusted: nothing to restore"])

    def test_state_lost_but_not_the_controller(self):
        self.c.identities["id-a"]["roles"] = ["gateway", "quarantine"]
        engine = self.engine()
        self.c.error = "down"
        self.assertEqual(engine.start(T0), [])
        self.assertIsNone(engine.resume())     # still to be started for the first time
        self.c.error = None
        [decision] = engine.start(T0 + 10)
        self.assertEqual((decision.identity, decision.new_level), ("gateway-a", QUARANTINE))
        engine.cycle(T0 + 20)
        engine.act()
        self.assertEqual(self.c.calls, [])     # it keeps the quarantine role
        self.assertEqual(engine.store.levels()["gateway-a"][0], QUARANTINE)

    def test_state_of_the_other_mode_is_refused(self):
        self.engine(active=False).close()
        with self.assertRaisesRegex(ValueError, "observe mode, not active"):
            self.engine()


if __name__ == "__main__":
    unittest.main()
