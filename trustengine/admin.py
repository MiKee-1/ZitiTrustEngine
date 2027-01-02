"""Admin interface: a web page with the state of the TrustEngine.

It shows levels with their reasons, facts, actions and alerts, and lets the
administrator restore a gateway: quarantine -> suspect, blocked -> trusted with
a new identity to enroll.

It decides nothing. It reads the state file, and a restore is only a row in its
`requests` table: the loop applies it in its next cycle, so the state has a
single writer of levels and checkpoints. It runs in a thread of its own: an
error in a page does not stop the loop.

Access: only on the address it is given (the it network), with its own user
and password (HTTP Basic). There is no TLS: the password is in clear on that
network.

  GET  /                       the page
  GET  /token?gateway=<name>   the one-time token of a gateway to be enrolled
  POST /restore                gateway, level (the one shown), note
"""

import base64
import hmac
import json
import shlex
import threading
import time
from contextlib import closing
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

from trustengine.events import format_time
from trustengine.store import Store

MAX_BODY = 10_000
MAX_NOTE = 500
ROWS = 30   # latest rows shown per table

STYLE = """
body { font: 15px sans-serif; margin: 2em; color: #222 }
table { border-collapse: collapse; margin-bottom: 2em }
th, td { border: 1px solid #ccc; padding: .35em .6em; text-align: left; vertical-align: top }
th { background: #eee }
.level0 { background: #d9f2d9 } .level1 { background: #fff2bf }
.level2 { background: #ffd9b3 } .level3 { background: #f5b8b8 }
.error { color: #a00 }
pre { margin: .4em 0 0 }
"""


class AdminServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, state_path, policy, mode, user, password):
        super().__init__(address, Handler)
        self.state_path = state_path
        self.policy = policy
        self.mode = mode
        self.user = user
        self.authorization = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        # What is not in the state file. Replaced as a whole by the loop.
        self.live = {"cycle": None, "api_error": None, "gateways": {}}

    def start(self):
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def publish(self, cycle, management):
        """Called by the loop after each cycle."""
        scope = set(self.policy["scope"]["roles"])
        # Not read in this cycle: the last known gateways are still shown.
        gateways = self.live["gateways"] if management.present is None else {
            i["name"]: i["token"] for i in management.present.values() if scope & set(i["roles"])}
        self.live = {"cycle": cycle, "api_error": management.error, "gateways": gateways}


class Handler(BaseHTTPRequestHandler):
    timeout = 10   # a client that stops halfway does not hold its thread

    def do_GET(self):
        if not self.authorized():
            return
        url = urlsplit(self.path)
        if url.path == "/":
            with closing(Store(self.server.state_path)) as store:
                self.answer(200, page(self.server, store))
        elif url.path == "/token":
            name = parse_qs(url.query).get("gateway", [""])[0]
            token = self.server.live["gateways"].get(name)
            if token is None:
                self.answer(404, "No token: unknown gateway, or already enrolled.")
            else:
                self.answer(200, token, "application/octet-stream",
                            {"Content-Disposition": f'attachment; filename="{quote(name)}.jwt"'})
        else:
            self.answer(404, "Not found.")

    def do_POST(self):
        if not self.authorized():
            return
        # The browser sends the password by itself, also for a form on another
        # site: that one has a different Origin.
        origin = self.headers.get("Origin")
        if origin is not None and origin != f"http://{self.headers.get('Host')}":
            return self.answer(403, "Request from another site.")
        if self.path != "/restore":
            return self.answer(404, "Not found.")
        try:
            length = int(self.headers.get("Content-Length", ""))
            if not 0 <= length <= MAX_BODY:
                raise ValueError
            form = parse_qs(self.rfile.read(length).decode())
            gateway, level = form["gateway"][0], int(form["level"][0])
            note = form["note"][0].strip()[:MAX_NOTE]
            if not note:
                raise ValueError
        except (ValueError, KeyError):
            return self.answer(400, "A gateway, its level and a note are needed.")
        with closing(Store(self.server.state_path)) as store:
            store.add_request(time.time(), gateway, level, note)
        self.answer(303, "", headers={"Location": "/"})

    def authorized(self):
        given = self.headers.get("Authorization", "")
        if hmac.compare_digest(given.encode(), self.server.authorization.encode()):
            return True
        self.answer(401, "Password needed.", headers={"WWW-Authenticate": 'Basic realm="TrustEngine"'})
        return False

    def answer(self, status, text, content_type="text/html; charset=utf-8", headers=None):
        body = text.encode()
        self.send_response(status)
        for name, value in {"Content-Type": content_type, "Content-Length": str(len(body)),
                            "Cache-Control": "no-store",
                            # No script can run, whatever ends up in a log line.
                            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline';"
                                                       " form-action 'self'; frame-ancestors 'none'",
                            **(headers or {})}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass   # the container's log is for facts, decisions and actions


# --- the page ---

def page(server, store):
    live, levels = server.live, store.levels()
    rows, still = [], False
    for name in sorted(set(live["gateways"]) | set(levels)):
        level, since, reason = levels.get(name, (0, None, "no decision so far"))
        way_out = ""
        if server.policy["levels"][level]["action"] != "none":
            way_out, still = restore_form(name, level), True
        elif live["gateways"].get(name):
            way_out, still = enrollment(server, name), True
        rows.append((name, Level(level), when(since), reason, way_out))

    status = f"{escape(server.mode)} mode, last cycle {when(live['cycle']) or 'not yet'}"
    if live["api_error"]:
        status += f' <span class="error">Management API not available: {escape(live["api_error"])}</span>'
    # Not while there is a note to write or a command to copy: a refresh would
    # delete the note, or the selection.
    refresh = "" if still else '<meta http-equiv="refresh" content="10">'

    def latest(columns, table, where=""):
        return store.db.execute(f"SELECT {columns} FROM {table} {where} ORDER BY id DESC LIMIT {ROWS}")

    def facts(where):
        return [(when(first), when(last), cycles, kind, cls, trust, identity or "no identity",
                 details, ", ".join(json.loads(origins)[:3]))
                for first, last, cycles, kind, cls, trust, identity, details, origins in latest(
                    "first_ts, last_ts, cycles, kind, class, trust, identity, details, origins",
                    "findings", where)]

    fact_head = ("first", "last", "cycles", "fact", "class", "trust", "gateway", "details", "log lines")
    names = [l["name"] for l in server.policy["levels"]]
    body = [
        f'<p>{status} - <a href="/">refresh</a></p>',
        table(names, "Gateways", ("gateway", "level", "since", "reason", "way out"), rows),
        table(names, "Restore requests", ("asked", "gateway", "from", "note", "outcome"),
              [(when(ts), who, Level(level), note, outcome or "waiting for the next cycle")
               for ts, who, level, note, outcome in
               latest("ts, identity, level, note, outcome", "requests")]),
        table(names, "Alerts", fact_head, facts("WHERE class = 'alert'")),
        table(names, "Decisions", ("cycle", "gateway", "from", "to", "reason"),
              [(when(ts), who, Level(old), Level(new), reason) for ts, who, old, new, reason in
               latest("cycle, identity, old_level, new_level, reason", "decisions")]),
        table(names, "Actions on OpenZiti", ("time", "gateway", "action", "error"),
              [(when(ts), who, action, error or "") for ts, who, action, error in
               latest("ts, identity, action, error", "actions")]),
        table(names, "Facts", fact_head, facts("WHERE class IN ('hard', 'soft')"))]
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">{refresh}'
            f"<title>TrustEngine</title><style>{STYLE}</style></head>"
            f"<body><h1>TrustEngine</h1>{''.join(body)}</body></html>")


class Html(str):
    """Text already escaped; everything else in a table is escaped by table()."""


class Level(int):
    """A trust level, shown by name and color."""


def table(level_names, title, head, rows):
    def cell(value):
        if isinstance(value, Level):
            return f'<td class="level{int(value)}">{escape(level_names[value])}</td>'
        return f"<td>{value if isinstance(value, Html) else escape(str(value))}</td>"

    lines = "".join(f"<tr>{''.join(map(cell, row))}</tr>" for row in rows)
    if not lines:
        lines = f'<tr><td colspan="{len(head)}">none</td></tr>'
    return (f"<h2>{title}</h2><table><tr>{''.join(f'<th>{h}</th>' for h in head)}</tr>"
            f"{lines}</table>")


def restore_form(name, level):
    return Html(
        '<form method="post" action="/restore">'
        f'<input type="hidden" name="gateway" value="{escape(name)}">'
        f'<input type="hidden" name="level" value="{level}">'
        f'<input name="note" required maxlength="{MAX_NOTE}" placeholder="what was checked">'
        " <button>Restore</button></form>")


def enrollment(server, name):
    """The token, and the command that takes it to the gateway: the TrustEngine
    cannot, it has no access to the identity directories."""
    host, port = server.server_address[:2]
    url = shlex.quote(f"http://{host}:{port}/token?gateway={quote(name)}")
    gateway = shlex.quote(name)
    command = f"""curl -sf -u {shlex.quote(server.user)} {url} \\
  | docker compose exec -T {gateway} sh -c 'cat > /tmp/token && test -s /tmp/token &&
    mv /tmp/token /identities/$GATEWAY_ID.jwt && rm -f /identities/$GATEWAY_ID.json' \\
  && docker compose restart {gateway}"""
    return Html(f'to be enrolled with its <a href="/token?gateway={quote(name)}">one-time token</a>.'
                " From the repository root (curl asks for the password of this page):"
                f"<pre>{escape(command)}</pre>")


def when(ts):
    return "" if ts is None else format_time(ts)[:19].replace("T", " ") + "Z"
