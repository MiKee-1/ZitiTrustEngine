"""Management API collector against a small fake controller.

The answers have the fields of the real ones (controller 1.6.19).
"""

import json
import threading
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer

from trustengine.collectors import Record
from trustengine.events import DECLARED, parse_time
from trustengine.identities import Identities
from trustengine.management import POSTURE_EVERY, ManagementClient, ManagementCollector
from trustengine.normalizer import Normalizer

T0 = parse_time("2026-01-01T00:00:00.000Z")


def identity(id_, name, roles=None, admin=False):
    return {"id": id_, "name": name, "roleAttributes": roles, "isAdmin": admin}


def denial(second):
    return {"when": f"2026-01-01T00:00:{second:02d}.500Z", "apiSessionId": "login-a",
            "serviceId": "s", "serviceName": "historian", "sessionType": "Dial",
            "policyFailures": [{"policyName": "historian-dial", "checks": [
                {"postureCheckName": "poller-running", "postureCheckType": "PROCESS",
                 "expectedValue": {"path": "/usr/local/bin/gateway-poller"},
                 "actualValue": {"isRunning": False, "hash": ""}}]}]}


class FakeController(BaseHTTPRequestHandler):
    def answer(self, status, data):
        body = json.dumps({"data": data}).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if "/authenticate" not in self.path:
            return self.do_PATCH()
        self.rfile.read(int(self.headers["Content-Length"]))
        self.server.logins += 1
        self.server.token = f"SECRET-{self.server.logins}"
        self.answer(200, {"token": self.server.token})

    def do_PATCH(self):
        s = self.server
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.headers["zt-session"] != s.token:
            self.answer(401, None)
        elif self.path in s.missing:
            self.answer(404, None)
        else:
            s.changes.append((self.command, self.path, json.loads(body) if body else None))
            self.answer(200, {})

    do_DELETE = do_PATCH

    def do_GET(self):
        s = self.server
        s.requests.append(self.path)
        if self.headers["zt-session"] != s.token:
            self.answer(401, None)
        elif self.path.endswith("/failed-service-requests"):
            self.answer(200, s.denials)
        elif self.path.endswith("/posture-data"):
            self.answer(200, {"processes": [
                {"postureCheckId": "c", "isRunning": True, "binaryHash": "h",
                 "lastUpdatedAt": "2026-01-01T00:00:01.000Z"}]})
        elif self.path.startswith("/fabric/v1/circuits"):
            self.answer(200, s.circuits)
        else:
            self.answer(200, s.identities)

    def log_message(self, *args):
        pass


class ManagementTest(unittest.TestCase):
    def setUp(self):
        s = self.server = HTTPServer(("127.0.0.1", 0), FakeController)
        s.logins, s.token, s.requests = 0, None, []
        s.changes, s.missing, s.circuits = [], set(), []
        s.identities = [identity("id-a", "gateway-a", ["gateway"]),
                        identity("id-0", "Default Admin", admin=True)]
        s.denials = [denial(1)]
        threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)
        self.identities = Identities()
        self.collector = self.new_collector()

    def new_collector(self):
        client = ManagementClient(f"http://127.0.0.1:{self.server.server_port}", "admin", "pw")
        return ManagementCollector(client, self.identities, ["gateway"])

    def denials(self, records):
        return [r.data["denial"]["when"][17:19] for r in records if "denial" in r.data]

    def test_identities_are_updated_in_place(self):
        names = self.identities.names
        self.collector.poll(T0)
        self.assertEqual(names, {"id-a": "gateway-a", "id-0": "Default Admin"})
        self.assertEqual(self.identities.admins, {"Default Admin"})
        self.server.identities = [identity("id-b", "gateway-b", ["gateway"])]
        self.collector.poll(T0 + 10)
        self.assertEqual(names["id-b"], "gateway-b")
        self.assertEqual(names["id-a"], "gateway-a")   # deleted, still known

    def test_each_denial_is_returned_once(self):
        self.assertEqual(self.denials(self.collector.poll(T0)), ["01"])
        self.server.denials = [denial(1), denial(2)]
        self.assertEqual(self.denials(self.collector.poll(T0 + 10)), ["02"])
        self.server.denials = []                       # the controller restarted
        self.assertEqual(self.denials(self.collector.poll(T0 + 20)), [])
        self.server.denials = [denial(3)]
        self.assertEqual(self.denials(self.collector.poll(T0 + 30)), ["03"])

    def test_posture_is_read_less_often_and_only_for_gateways(self):
        for n in range(POSTURE_EVERY + 1):
            self.collector.poll(T0 + 10 * n)
        posture = [p for p in self.server.requests if p.endswith("posture-data")]
        self.assertEqual(posture, ["/edge/management/v1/identities/id-a/posture-data"] * 2)

    def test_one_login_until_the_session_expires(self):
        self.collector.poll(T0)
        self.collector.poll(T0 + 10)
        self.assertEqual(self.server.logins, 1)
        self.server.token = "gone"
        self.collector.poll(T0 + 20)
        self.assertEqual(self.server.logins, 2)
        self.assertIsNone(self.collector.error)

    def test_changes(self):
        client = self.collector.client
        client.set_roles("id-a", ["quarantine"])
        client.close_circuit("c1")
        client.delete_identity("id-a")
        self.assertEqual(self.server.changes, [
            ("PATCH", "/edge/management/v1/identities/id-a", {"roleAttributes": ["quarantine"]}),
            ("DELETE", "/fabric/v1/circuits/c1", {"immediate": True}),
            ("DELETE", "/edge/management/v1/identities/id-a", None)])

    def test_new_identity_and_its_token(self):
        self.collector.client.create_identity("gateway-a", ["gateway"])
        [(method, path, body)] = self.server.changes
        self.assertEqual((method, path), ("POST", "/edge/management/v1/identities"))
        self.assertEqual((body["roleAttributes"], body["enrollment"], body["isAdmin"]),
                         (["gateway"], {"ott": True}, False))
        self.server.identities[0]["enrollment"] = {"ott": {"jwt": "SECRET-JWT"}}
        self.collector.poll(T0)
        self.assertEqual(self.collector.present["id-a"]["token"], "SECRET-JWT")
        self.assertIsNone(self.collector.present["id-0"]["token"])
        for state in (self.collector.to_state(), self.identities.to_state()):
            self.assertNotIn("SECRET", json.dumps(state))

    def test_change_after_the_session_expired_is_done_once(self):
        client = self.collector.client
        client.login()
        self.server.token = "gone"
        client.set_roles("id-a", ["quarantine"])
        self.assertEqual((len(self.server.changes), self.server.logins), (1, 2))

    def test_deleting_what_is_already_gone_is_not_an_error(self):
        self.server.missing = {"/edge/management/v1/identities/id-a"}
        self.collector.client.delete_identity("id-a")
        with self.assertRaises(urllib.error.HTTPError):
            self.collector.client.set_roles("id-a", ["quarantine"])

    def test_open_circuits_are_those_of_the_identity(self):
        self.server.circuits = [{"id": "c1", "tags": {"clientId": "id-a"}},
                                {"id": "c2", "tags": {"clientId": "id-b"}},
                                {"id": "c3", "tags": None}]
        self.assertEqual(self.collector.client.open_circuits("id-a"), ["c1"])

    def test_an_unreachable_api_is_reported_not_raised(self):
        self.collector.poll(T0)
        self.server.identities = [{"unexpected": 1}]
        self.assertEqual(self.collector.poll(T0 + 10), [])
        self.assertIn("KeyError", self.collector.error)
        self.collector.client.url = "http://127.0.0.1:1"
        self.assertEqual(self.collector.poll(T0 + 20), [])
        self.assertIsNotNone(self.collector.error)
        self.assertEqual(self.identities.names["id-a"], "gateway-a")

    def test_restart_does_not_repeat_denials_and_saves_no_token(self):
        self.collector.poll(T0)
        state = json.dumps(self.collector.to_state())
        self.assertNotIn("SECRET", state)
        second = self.new_collector()
        second.from_state(json.loads(state))
        self.assertEqual(self.denials(second.poll(T0 + 10)), [])

    def test_events_are_declared_and_attributed(self):
        normalizer = Normalizer(self.identities.names)
        normalizer.add(self.collector.poll(T0 + 5))
        normalizer.correlator.login("id-a", "10.19.1.21", "login-a")
        denied, posture = normalizer.release(T0 + 10)
        self.assertEqual((denied.type, denied.identity, denied.ip, denied.trust),
                         ("dial_denied", "gateway-a", "10.19.1.21", DECLARED))
        self.assertEqual(denied.origin, "management-api/identities/id-a/failed-service-requests"
                                        "@2026-01-01T00:00:01.500Z")
        self.assertEqual((posture.type, posture.trust), ("posture_reported", DECLARED))
        self.assertTrue(posture.details["processes"][0]["running"])

    def test_posture_of_a_stopped_poller(self):
        # "isRunning" is left out when false.
        process = {"postureCheckId": "c", "lastUpdatedAt": "2026-01-01T00:00:01.000Z"}
        normalizer = Normalizer({"id-a": "gateway-a"})
        normalizer.add([Record("management-api", "p", None, {
            "identity_id": "id-a", "read_at": T0, "posture": {"processes": [process]}})])
        [event] = normalizer.release(T0 + 10)
        self.assertFalse(event.details["processes"][0]["running"])


if __name__ == "__main__":
    unittest.main()
