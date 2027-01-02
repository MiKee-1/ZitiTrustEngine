"""Admin interface over HTTP: access, the page, the requests it records."""

import base64
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from html import unescape
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlencode

from trustengine.admin import AdminServer
from trustengine.detector import Finding
from trustengine.evaluator import Decision, load_policy
from trustengine.store import Store

POLICY = load_policy()
QUARANTINE = 2


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class AdminTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "s"
        self.store = Store(path)
        self.addCleanup(self.store.close)
        self.server = AdminServer(("127.0.0.1", 0), path, POLICY, "active", "me", "pw")
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01},
                         daemon=True).start()
        self.publish({"gateway-a": None, "gateway-b": "JWT-B"})
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def publish(self, tokens, error=None):
        present = None if error else {n: {"name": n, "roles": ["gateway"], "token": t}
                                      for n, t in tokens.items()}
        if present:
            present["h"] = {"name": "ziti-host", "roles": ["historian-host"], "token": "JWT-H"}
        self.server.publish(100, SimpleNamespace(present=present, error=error))

    def call(self, path, form=None, password="pw", **headers):
        request = urllib.request.Request(
            self.url + path, data=None if form is None else urlencode(form).encode(),
            headers={"Authorization": "Basic " + base64.b64encode(f"me:{password}".encode()).decode(),
                     **headers})
        try:
            with urllib.request.build_opener(NoRedirect).open(request, timeout=5) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read().decode()

    def quarantine(self, reason="writes"):
        self.store.save_cycle(100, [], None, [Decision("gateway-a", 100, 0, QUARANTINE, reason)], {})

    def test_password(self):
        form = {"gateway": "gateway-a", "level": 2, "note": "n"}
        for path, body in (("/", None), ("/token?gateway=gateway-b", None), ("/restore", form)):
            self.assertEqual(self.call(path, body, password="wrong")[0], 401)
        self.assertEqual(self.store.pending_requests(), [])

    def test_restore_is_only_recorded(self):
        self.assertNotIn("<form", self.call("/")[1])
        self.quarantine()
        self.assertIn("<form", self.call("/")[1])
        status, _ = self.call("/restore", {"gateway": "gateway-a", "level": 2, "note": "checked"},
                              Origin=self.url)
        self.assertEqual(status, 303)
        [(_, gateway, level, note)] = self.store.pending_requests()
        self.assertEqual((gateway, level, note), ("gateway-a", QUARANTINE, "checked"))
        self.assertEqual(self.store.levels()["gateway-a"][0], QUARANTINE)
        self.assertIn("waiting for the next cycle", self.call("/")[1])

    def test_bad_requests(self):
        good = {"gateway": "gateway-a", "level": 2, "note": "n"}
        self.assertEqual(self.call("/restore", good, Origin="http://elsewhere")[0], 403)
        for change in ({"note": "  "}, {"level": "x"}, {"gateway": ""}):
            self.assertEqual(self.call("/restore", good | change)[0], 400)
        self.assertEqual(self.store.pending_requests(), [])

    def test_token_only_of_gateways_to_be_enrolled(self):
        self.assertIn("/token?gateway=gateway-b", self.call("/")[1])
        self.assertEqual(self.call("/token?gateway=gateway-b"), (200, "JWT-B"))
        for name in ("gateway-a", "ziti-host", "nobody"):
            self.assertEqual(self.call(f"/token?gateway={name}")[0], 404)

    def test_enrollment_command(self):
        page = unescape(self.call("/")[1])
        self.assertIn(f"curl -sf -u me '{self.url}/token?gateway=gateway-b'", page)
        self.assertIn("docker compose restart gateway-b", page)
        self.assertNotIn("docker compose restart gateway-a", page)
        self.assertNotIn("JWT-B", page)
        # it has to be copied: no refresh until the gateway is enrolled
        self.assertNotIn('http-equiv="refresh"', page)
        self.publish({"gateway-a": None, "gateway-b": None})
        page = self.call("/")[1]
        self.assertNotIn("docker compose", page)
        self.assertIn('http-equiv="refresh"', page)

    def test_text_from_the_logs_is_escaped(self):
        self.quarantine("<script>1</script>")
        self.store.save_cycle(110, [Finding("login_failed", None, 110, 1, 2, 1, "observed", ("f:1",),
                                            {"reason": "<img src=x>"})], lambda f: "alert", [], {})
        page = self.call("/")[1]
        self.assertNotIn("<script>", page)
        self.assertNotIn("<img", page)
        self.assertIn("&lt;img src=x&gt;", page)

    def test_api_error_keeps_the_known_gateways(self):
        self.publish({}, error="down")
        page = self.call("/")[1]
        self.assertIn("not available: down", page)
        self.assertIn("gateway-b", page)


if __name__ == "__main__":
    unittest.main()
