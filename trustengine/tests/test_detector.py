"""Detector on hand-written events.

Each test builds the few events a rule looks at, including the cases the
archived runs do not contain (unknown IPs, osquery stopping, a clone that logs
in again, a restored state).
"""

import json
import unittest

from trustengine.detector import Detector
from trustengine.events import AMBIGUOUS, DECLARED, OBSERVED, RESOLVED, UNKNOWN, Event

CONFIG = {
    "it_networks": ["10.19.2.0/24"],
    "cloned_identity": {"inactivity_s": 60},
    "sends_without_reads": {"min_s": 30, "min_circuits": 3},
    "rhythm": {"window_s": 60, "expected_interval_s": 10, "factor": 1.5},
    "second_modbus_connection": {"window_s": 60},
    "osquery_missing": {"after_s": 100, "never_seen_s": 240},
    "posture_contradiction": {"process": "/bin/poller", "modbus_port": "502", "snapshots": 2},
}
IP_A, IP_CLONE, IP_ADMIN = "10.19.1.21", "10.19.1.66", "10.19.2.10"


def event(ts, type_, identity="gateway-a", ip=IP_A, trust=OBSERVED, **details):
    return Event(ts=ts, source="test", type=type_, trust=trust,
                 attribution=RESOLVED if identity else UNKNOWN, identity=identity,
                 identity_id=identity, ip=ip, origin=f"test:{ts:g}", details=details)


def read(ts, ip=IP_A, port=40000, pdu="REQ", **kw):
    return event(ts, "modbus_read", ip=ip, port=port, pdu=pdu, func="READ_HOLDING_REGISTERS", **kw)


def write(ts, ip=IP_A, port=40000, pdu="REQ"):
    return event(ts, "modbus_write", ip=ip, port=port, pdu=pdu, func="WRITE_SINGLE_REGISTER")


def circuit(ts, ip=IP_A):
    return event(ts, "circuit_opened", ip=ip)


def login(ts, ip=IP_A, identity="gateway-a"):
    return event(ts, "login", identity=identity, ip=ip)


def osquery(ts):
    return event(ts, "osquery_processes", ip=None, trust=DECLARED)


def sockets(ts, *states):
    return event(ts, "osquery_modbus_sockets", ip=None, trust=DECLARED,
                 sockets=[{"state": s, "remote_port": "502"} for s in states])


def posture(ts, running=True, updated=0):
    return event(ts, "posture_reported", ip=None, trust=DECLARED,
                 processes=[{"running": running, "updated": updated, "hash": "h", "check_id": "c"}])


def run(events, until, interval=10, detector=None):
    """Feeds the events to a detector in 10 s cycles; returns its findings."""
    detector = detector or Detector(CONFIG, admins={"Default Admin"})
    events = sorted(events, key=lambda e: e.ts)
    findings, now = [], 0
    while now < until:
        now += interval
        new = [e for e in events if now - interval < e.ts <= now]
        findings += detector.cycle(now, new)
    return findings


def kinds(findings):
    return {f.kind for f in findings}


def poller(start, end, ip=IP_A):
    """A healthy poller: a read and then a circuit every 10 s."""
    events = []
    for t in range(start, end, 10):
        events += [read(t + 0.1, ip), read(t + 0.11, ip, pdu="RESP"), circuit(t + 0.2, ip)]
    return events


class HealthyGateway(unittest.TestCase):
    def test_no_findings(self):
        events = [login(0)] + poller(1, 600) + [osquery(t) for t in range(5, 600, 30)]
        self.assertEqual(run(events, until=600), [])

    def test_restart_with_a_new_port_is_normal(self):
        # The old connection is closed before the new one starts.
        events = [login(0)] + poller(1, 300)
        events += [event(301, "modbus_connection_closed", port=40000)]
        events += [read(t + 0.1, port=40001) for t in range(305, 600, 10)]
        events += [osquery(t) for t in range(5, 600, 30)]
        self.assertEqual(run(events, until=600), [])


class ModbusWrite(unittest.TestCase):
    def test_write_request_is_found_once(self):
        found = run([login(0)] + poller(1, 100) + [write(50.3), write(50.31, pdu="RESP")], 100)
        self.assertEqual([(f.kind, f.count, f.trust) for f in found], [("modbus_write", 1, OBSERVED)])


class ClonedIdentity(unittest.TestCase):
    def test_second_ip_in_use_while_the_first_is_active(self):
        events = [login(0)] + poller(1, 600) + [login(100, IP_CLONE)] + poller(101, 200, IP_CLONE)
        found = [f for f in run(events, 600) if f.kind == "cloned_identity"]
        self.assertEqual(found[0].first_ts, 100)
        self.assertEqual(found[0].details["ips"], [IP_A, IP_CLONE])
        # Only the clone's activity makes the fact, the gateway's does not; its
        # login stays open (no sdk-offline), but once quiet it no longer counts.
        self.assertEqual(max(f.last_ts for f in found), 191.2)

    def test_old_ip_with_no_activity_does_not_count(self):
        # A login long gone quiet, then the same identity from another IP.
        events = [login(0, IP_CLONE), login(200)] + poller(201, 400)
        self.assertNotIn("cloned_identity", kinds(run(events, 400)))

    def test_a_new_login_of_the_clone_counts_again(self):
        events = [login(0)] + poller(1, 600) + [login(100, IP_CLONE), login(400, IP_CLONE)]
        found = [f.first_ts for f in run(events, 600) if f.kind == "cloned_identity"]
        self.assertEqual(found, [100, 400])


class SendsWithoutReads(unittest.TestCase):
    def test_poller_stopped_while_a_probe_dials(self):
        # Case 4: reads stop and a probe makes circuits for 12 s more, every second.
        events = [login(0)] + poller(1, 100) + [circuit(91.5 + i) for i in range(12)]
        self.assertNotIn("sends_without_reads", kinds(run(events, 300)))

    def test_circuits_go_on_without_reads(self):
        # Scenario 3: the circuits keep their rhythm, the reads stop at 91.
        events = [login(0)] + poller(1, 100) + [circuit(t + 0.2) for t in range(101, 300, 10)]
        found = [f for f in run(events, 300) if f.kind == "sends_without_reads"]
        self.assertEqual(found[0].first_ts, 121.2)   # 30 s after the last read
        self.assertEqual(found[0].details["last_read"], 91.1)

    def test_reading_again_resets_it(self):
        events = [login(0)] + poller(1, 100) + [circuit(101.2), circuit(111.2)] + poller(121, 300)
        self.assertNotIn("sends_without_reads", kinds(run(events, 300)))


class Rhythm(unittest.TestCase):
    def test_twice_the_reads_of_one_identity(self):
        # A clone at the same rhythm from another IP: each IP is regular, the
        # identity reads twice as often.
        events = [login(0)] + poller(1, 300) + [login(100, IP_CLONE)] + poller(105, 300, IP_CLONE)
        found = [f for f in run(events, 300) if f.kind == "rhythm"]
        self.assertTrue(found)
        self.assertGreater(found[0].cycle, 100)
        self.assertEqual(found[-1].details["reads"], 12)


class SecondConnection(unittest.TestCase):
    def test_a_second_port_while_the_first_is_in_use(self):
        events = [login(0)] + poller(1, 300) + [write(t + 0.3, port=40001) for t in range(100, 300, 30)]
        found = [f for f in run(events, 300) if f.kind == "second_modbus_connection"]
        self.assertTrue(found)
        self.assertEqual(found[0].details["ports"], ["40000", "40001"])


class Osquery(unittest.TestCase):
    def test_never_seen(self):
        found = [f for f in run([login(0)] + poller(1, 300), 300) if f.kind == "osquery_missing"]
        self.assertEqual([f.cycle for f in found], [250, 260, 270, 280, 290, 300])
        self.assertEqual((found[0].trust, found[0].details["never_seen"]), (DECLARED, True))

    def test_first_snapshot_later_than_the_gateway(self):
        events = [login(0)] + poller(1, 300) + [osquery(t) for t in range(156, 300, 30)]
        self.assertNotIn("osquery_missing", kinds(run(events, 300)))

    def test_never_seen_starts_again_after_a_pause(self):
        events = [login(0)] + poller(1, 100) + poller(200, 400)
        self.assertNotIn("osquery_missing", kinds(run(events, 400)))

    def test_missing_while_the_identity_is_active(self):
        events = [login(0)] + poller(1, 400) + [osquery(t) for t in range(5, 100, 30)]
        found = [f for f in run(events, 400) if f.kind == "osquery_missing"]
        self.assertEqual(found[0].cycle, 200)   # last snapshot at 95, more than 100 s
        self.assertEqual(found[0].trust, DECLARED)

    def test_not_missing_once_the_identity_is_inactive(self):
        events = [login(0)] + poller(1, 100) + [osquery(5)]
        found = [f.cycle for f in run(events, 400) if f.kind == "osquery_missing"]
        self.assertEqual(found, [110, 120, 130, 140, 150])   # 60 s after the last read


class Alerts(unittest.TestCase):
    def test_modbus_from_unknown_and_shared_ips(self):
        unknown = event(5, "modbus_read", identity=None, ip="10.19.1.99", port=1, pdu="REQ")
        shared = Event(6, "test", "modbus_read", OBSERVED, AMBIGUOUS, None, None, "10.19.1.98",
                       "test:6", {"port": 1, "pdu": "REQ", "candidates": ["gateway-a", "gateway-b"]})
        found = run([unknown, shared], 20)
        self.assertEqual([(f.kind, f.identity, f.details["attribution"]) for f in found],
                         [("unattributed_modbus", None, UNKNOWN), ("unattributed_modbus", None, AMBIGUOUS)])
        self.assertEqual(found[1].details["candidates"], ["gateway-a", "gateway-b"])

    def test_tls_failures_from_the_it_network_are_noise(self):
        noise = event(5, "login_failed", identity=None, ip=IP_ADMIN, reason="TLS handshake failed")
        real = event(6, "login_failed", identity=None, ip=IP_CLONE, reason="unknown certificate")
        found = run([noise, real], 20)
        self.assertEqual([(f.kind, f.details["ip"]) for f in found], [("login_failed", IP_CLONE)])

    def test_admin_login_from_outside_the_it_network(self):
        events = [login(5, IP_ADMIN, "Default Admin"), login(6, IP_CLONE, "Default Admin")]
        found = [f for f in run(events, 20) if f.kind == "admin_login_unexpected_network"]
        self.assertEqual([f.details["ip"] for f in found], [IP_CLONE])


class RestartedPoller(unittest.TestCase):
    def test_end_of_the_old_connection_known_late(self):
        # conn.log comes about 6 s after the close: for a cycle both ports look open.
        events = poller(1, 291) + [read(292 + 10 * n, port=40001) for n in range(5)]
        self.assertNotIn("second_modbus_connection", kinds(run(events, 340)))


class Posture(unittest.TestCase):
    READINGS = [posture(t) for t in range(5, 300, 30)]

    def test_running_but_no_connection_to_the_plc(self):
        # Scenario 3: a fake poller that reads nothing.
        events = self.READINGS + [sockets(t) for t in range(10, 300, 30)]
        found = [f for f in run(events, 300) if f.kind == "posture_contradiction"]
        self.assertTrue(found)
        self.assertEqual((found[0].trust, found[0].count), (DECLARED, 2))

    def test_running_but_no_process(self):
        events = self.READINGS + [osquery(t) for t in range(10, 300, 30)]
        self.assertIn("posture_contradiction", kinds(run(events, 300)))

    def test_agreeing_or_a_single_snapshot(self):
        states = [["ESTABLISHED"], ["TIME_WAIT"], ["ESTABLISHED", "TIME_WAIT"]] * 3
        events = self.READINGS + [sockets(10 + 30 * n, *s) for n, s in enumerate(states)]
        self.assertNotIn("posture_contradiction", kinds(run(events, 300)))

    def test_stopped_poller_is_not_a_contradiction(self):
        # Case 4: it stops at 101, but the posture read at 95 still said running.
        events = [posture(t) for t in range(5, 100, 30)]
        events += [posture(t, running=False, updated=103) for t in range(125, 300, 30)]
        events += [sockets(t, *(["ESTABLISHED"] if t < 101 else [])) for t in range(2, 300, 20)]
        self.assertNotIn("posture_contradiction", kinds(run(events, 300)))

    def test_snapshots_from_before_the_poller_started(self):
        events = [posture(t, updated=100) for t in range(105, 300, 30)]
        events += [sockets(t) for t in (30, 60, 90)] + [sockets(120, "ESTABLISHED")]
        self.assertNotIn("posture_contradiction", kinds(run(events, 300)))

    def test_native_denial_is_recorded(self):
        denied = event(5, "dial_denied", trust=DECLARED, checks=[{"name": "poller-running"}])
        [found] = run([denied], 10)
        self.assertEqual((found.kind, found.details["checks"]), ("native_denial", ["poller-running"]))


class SavedState(unittest.TestCase):
    def test_restored_detector_goes_on_the_same_way(self):
        events = ([login(0)] + poller(1, 600) + [login(100, IP_CLONE)] + poller(101, 300, IP_CLONE)
                  + [osquery(t) for t in range(5, 200, 30)]
                  + [posture(t) for t in range(6, 400, 30)] + [sockets(t) for t in range(7, 400, 30)])
        events.sort(key=lambda e: e.ts)
        whole = run(events, 600)

        first = Detector(CONFIG, admins={"Default Admin"})
        part = run([e for e in events if e.ts <= 250], 250, detector=first)
        second = Detector(CONFIG, admins={"Default Admin"})
        second.from_state(json.loads(json.dumps(first.to_state())))
        findings, now = [], 250
        while now < 600:
            now += 10
            findings += second.cycle(now, [e for e in events if now - 10 < e.ts <= now])
        self.assertEqual(part + findings, whole)


if __name__ == "__main__":
    unittest.main()
