"""Normalizer on hand-written records.

These cover what the archived runs do not contain: Modbus from unknown or
shared IPs, late records, failed logins of a gateway. The fields of the failed
logins are those of real lines (controller 1.6.19).
"""

import unittest

from trustengine.collectors import Record
from trustengine.normalizer import Normalizer

NAMES = {"id-a": "gateway-a", "id-b": "gateway-b"}
IP_A, IP_B, IP_CLONE = "10.19.1.21", "10.19.1.22", "10.19.1.66"


def at(second):
    return f"2026-01-01T00:00:{second:012.9f}Z"


T0 = 1767225600.0   # 2026-01-01T00:00:00Z


def controller(second, namespace, event_type, **fields):
    return Record("controller-events", "controller/events.json", 1,
                  {"timestamp": at(second), "namespace": namespace, "event_type": event_type,
                   **fields})


def login(second, identity, ip, login_id="login-1"):
    return controller(second, "edge.apiSessions", "created", identity_id=identity, id=login_id,
                      type="jwt", ip_address=f"{ip}:40000", token="SECRET")


def circuit(second, event_type, circuit_id="c1", session="session-1"):
    return controller(second, "fabric.circuits", event_type, circuit_id=circuit_id,
                      client_id=session, service_id="s", duration=5_000_000,
                      tags={"clientId": "id-a"})


def modbus(second, ip, func="READ_HOLDING_REGISTERS"):
    return Record("zeek-modbus", "zeek/1/modbus.log", 9,
                  {"ts": f"{T0 + second:.6f}", "uid": "C1", "id.orig_h": ip, "id.orig_p": "50000",
                   "func": func, "pdu_type": "REQ", "exception": "-"})


def conn(second, state="SF", proto="tcp", port="502"):
    return Record("zeek-conn", "zeek/1/conn.log", 9,
                  {"ts": f"{T0 + second:.6f}", "uid": "C1", "id.orig_h": IP_A,
                   "id.orig_p": "50000", "id.resp_p": port, "proto": proto,
                   "duration": "3.0", "conn_state": state})


class NormalizerTest(unittest.TestCase):
    def setUp(self):
        self.n = Normalizer(NAMES, delay=2.0)

    def events(self, *records, now=60):
        self.n.add(records)
        return self.n.release(T0 + now)

    def test_reading_order_does_not_matter(self):
        # Zeek read before the login that explains it.
        read, = [e for e in self.events(modbus(1.1, IP_A), login(1.0, "id-a", IP_A))
                 if e.type == "modbus_read"]
        self.assertEqual((read.identity, read.attribution), ("gateway-a", "resolved"))
        self.assertEqual(read.origin, "zeek/1/modbus.log:9")

    def test_records_wait_for_the_delay(self):
        self.assertEqual(self.events(login(5, "id-a", IP_A), now=6), [])
        self.assertEqual(len(self.events(now=7)), 1)

    def test_late_record_is_kept_and_counted(self):
        self.events(login(1, "id-a", IP_A), modbus(10, IP_A), now=20)
        late, = self.events(modbus(5, IP_A), now=20)
        self.assertEqual(late.identity, "gateway-a")
        self.assertEqual(self.n.late, {"zeek-modbus": 1})

    def test_unknown_and_shared_ip(self):
        unknown, *_, shared = self.events(modbus(1, IP_A), login(2, "id-a", IP_A),
                                          login(3, "id-b", IP_A, "login-2"), modbus(4, IP_A))
        self.assertEqual((unknown.identity, unknown.attribution), (None, "unknown"))
        self.assertEqual((shared.identity, shared.attribution), (None, "ambiguous"))
        self.assertEqual(shared.details["candidates"], ["gateway-a", "gateway-b"])

    def test_offline_keeps_the_attribution(self):
        last = self.events(login(1, "id-a", IP_A),
                           controller(2, "sdk", "sdk-offline", identity_id="id-a"),
                           modbus(3, IP_A))[-1]
        self.assertEqual((last.attribution, last.identity), ("resolved", "gateway-a"))

    def test_circuit_has_the_ip_of_its_own_login(self):
        opened = self.events(
            login(1, "id-a", IP_A, "login-1"), login(2, "id-a", IP_CLONE, "login-2"),
            controller(3, "edge.sessions", "created", id="session-2", api_session_id="login-2",
                       identity_id="id-a", session_type="Dial", service_id="s"),
            circuit(4, "created", session="session-2"))[-1]
        self.assertEqual((opened.type, opened.identity, opened.ip),
                         ("circuit_opened", "gateway-a", IP_CLONE))

    def test_double_closure_is_discarded(self):
        types = [e.type for e in self.events(circuit(1, "created"), circuit(2, "deleted"),
                                             circuit(2.00001, "deleted"))]
        self.assertEqual(types, ["circuit_opened", "circuit_closed"])
        self.assertEqual(sum(self.n.discarded.values()), 1)

    def test_modbus_functions(self):
        funcs = ["READ_COILS", "WRITE_SINGLE_REGISTER", "READ_WRITE_MULTIPLE_REGISTERS",
                 "DIAGNOSTICS"]
        types = [e.type for e in self.events(*(modbus(i, IP_A, f) for i, f in enumerate(funcs)))]
        self.assertEqual(types, ["modbus_read", "modbus_write", "modbus_write", "modbus_other"])

    def test_only_ended_modbus_connections(self):
        closed, = self.events(conn(1), conn(1, state="S1"), conn(1, proto="udp"),
                              conn(1, port="80"))
        self.assertEqual((closed.type, closed.ts), ("modbus_connection_closed", T0 + 4))
        self.assertEqual(sum(self.n.discarded.values()), 3)

    def test_failed_logins(self):
        def log(second, **fields):
            return Record("controller-log", "controller/controller.log", 1,
                          {"time": at(second), **fields})
        disabled, deleted = self.events(
            log(1, msg="authentication failed, identity is disabled (disabledAt: "
                "2026-12-28T15:54:02Z, disabledUntil: forever)", identityId="id-a",
                changeContext={"src.remote": f"{IP_A}:35556"}),
            log(2, msg="failed to find authenticator by fingerprint", fingerprint="ab",
                changeContext={"src.remote": f"{IP_B}:49898"}),
            log(3, msg="something else"))
        self.assertEqual((disabled.type, disabled.identity), ("login_failed", "gateway-a"))
        self.assertEqual((disabled.ip, disabled.details["port"]), (IP_A, 35556))
        self.assertEqual(deleted.ip, IP_B)
        self.assertEqual((deleted.attribution, deleted.details["fingerprint"]), ("unknown", "ab"))

    def test_osquery_identity_is_the_directory_not_the_declared_host(self):
        e, = self.events(Record("osquery", "osquery/gateway-a/osqueryd.snapshots.log", 1,
                                {"name": "processes", "unixTime": T0, "snapshot": [],
                                 "hostIdentifier": "gateway-b"}))
        self.assertEqual((e.identity, e.identity_id, e.trust), ("gateway-a", "id-a", "declared"))
        self.assertEqual(e.details["host_identifier"], "gateway-b")

    def test_malformed_records_do_not_stop_the_others(self):
        good = {"name": "processes", "unixTime": T0, "snapshot": [], "hostIdentifier": "x"}
        bad = [{"name": "processes"}, {**good, "snapshot": 3}, {**good, "snapshot": ["x"]},
               {**good, "unixTime": "soon"}, {**good, "unixTime": float("nan")},
               {**good, "unixTime": -1e300}]
        events = self.events(*(Record("osquery", "osquery/gateway-a/f.log", i, data)
                               for i, data in enumerate([*bad, good])))
        self.assertEqual(len(events), 1)
        self.assertEqual(self.n.discarded, {("osquery", "malformed record"): len(bad)})

    def test_tokens_never_reach_an_event(self):
        for e in self.events(login(1, "id-a", IP_A)):
            self.assertNotIn("SECRET", e.to_json())


if __name__ == "__main__":
    unittest.main()
