"""Normalizer: turns the records of every source into common events.

Two steps:

  add()      reads the time and the useful fields of each record, or discards
             it with a reason, and keeps it waiting;
  release()  takes the waiting records older than `delay`, in time order,
             updates the correlator and returns them as events.

The wait is needed because sources are read one after the other: a gateway's
first Modbus request comes about 0.1 s after its login, and attributing it
before having read that login would make it look like an unknown machine.

Only the fields named here reach an event. Session tokens, present in the
controller events, are never copied.
"""

import collections
import heapq
from dataclasses import asdict, dataclass, field

from trustengine.collectors import Discard, Record
from trustengine.correlator import Correlator
from trustengine.events import (AMBIGUOUS, DECLARED, OBSERVED, RESOLVED, UNKNOWN,
                                Event, parse_time)

# Seconds. On the live lab every source is on disk within about 1 s, except
# conn.log, about 6 s after a connection ends: that one is always late.
DEFAULT_DELAY = 2.0
# A record dated further ahead than this is discarded: osquery's times are
# written by the gateway, and a date in the future would wait forever.
MAX_AHEAD = 60.0
MODBUS_PORT = "502"

# How the messages of the controller's process log about failed logins start
# (some go on with dates). Failed logins never appear among its events.
LOGIN_FAILURES = {
    "authentication failed, identity is disabled": "identity disabled",
    "failed to find authenticator by fingerprint": "unknown certificate",
    "could not authenticate, password does not match": "wrong password",
    "handshake failed": "TLS handshake failed",
}

PROCESS_FIELDS = ("pid", "parent", "name", "path", "cmdline", "start_time")
SOCKET_FIELDS = ("pid", "local_address", "local_port", "remote_address", "remote_port", "state")


@dataclass
class Draft:
    """A record already understood, still to be attributed to an identity."""
    ts: float
    type: str
    trust: str = OBSERVED
    identity_id: str | None = None   # when the source gives the identity...
    gateway: str | None = None       # ...or only its name
    ip: str | None = None
    details: dict = field(default_factory=dict)


class Normalizer:
    def __init__(self, names, delay=DEFAULT_DELAY):
        self.names = names                     # identity id -> name
        self.delay = delay
        self.correlator = Correlator(names)
        self.waiting = []                      # heap of (ts, arrival, draft, record)
        self.arrivals = 0                      # keeps the reading order when times are equal
        self.open_circuits = set()
        self.last_released = float("-inf")
        self.late = collections.Counter()      # source -> events released out of order
        self.discarded = collections.Counter() # (source, reason) -> records

    def add(self, records, now=None):
        """now: current time, None in replay, where every record is still to come."""
        for record in records:
            try:
                draft = parse(record)
                if now is not None and draft.ts > now + MAX_AHEAD:
                    raise Discard("date in the future")
            except Discard as reason:
                self.discarded[record.source, str(reason)] += 1
            else:
                self.arrivals += 1
                # Only where the record comes from is kept, not its content: the
                # raw controller events carry session tokens.
                origin = Record(record.source, record.path, record.line, {})
                heapq.heappush(self.waiting, (draft.ts, self.arrivals, draft, origin))

    def malformed(self):
        """source -> records that made no sense: worth a look, unlike the other discards."""
        return {source: n for (source, reason), n in self.discarded.items()
                if reason == "malformed record"}

    def release(self, now):
        """Events that happened up to `delay` seconds before `now`."""
        events = []
        while self.waiting and self.waiting[0][0] <= now - self.delay:
            ts, _, draft, record = heapq.heappop(self.waiting)
            if ts < self.last_released:
                # Read too late to be put in its place: kept, but counted.
                self.late[record.source] += 1
            self.last_released = max(self.last_released, ts)
            try:
                self.update_state(draft)
            except Discard as reason:
                self.discarded[record.source, str(reason)] += 1
            else:
                events.append(self.attribute(draft, record))
        return events

    def to_state(self):
        return {
            "correlator": self.correlator.to_state(),
            "waiting": [[ts, n, asdict(d), [r.source, r.path, r.line]]
                        for ts, n, d, r in self.waiting],
            "arrivals": self.arrivals,
            "open_circuits": sorted(self.open_circuits),
            # None before the first release: JSON has no infinity.
            "last_released": None if self.last_released == float("-inf") else self.last_released,
            "late": dict(self.late),
            "discarded": [[source, reason, n] for (source, reason), n in self.discarded.items()],
        }

    def from_state(self, state):
        self.correlator.from_state(state["correlator"])
        # A list in the saved order is still a valid heap.
        self.waiting = [(ts, n, Draft(**d), Record(*r, {})) for ts, n, d, r in state["waiting"]]
        self.arrivals = state["arrivals"]
        self.open_circuits = set(state["open_circuits"])
        last = state["last_released"]
        self.last_released = float("-inf") if last is None else last
        self.late = collections.Counter(state["late"])
        self.discarded = collections.Counter(
            {(source, reason): n for source, reason, n in state["discarded"]})

    def update_state(self, draft):
        """What this event changes in the IP/identity bindings and open circuits."""
        d = draft.details
        if draft.type == "login":
            self.correlator.login(draft.identity_id, draft.ip, d["login_id"])
        elif draft.type == "identity_offline":
            self.correlator.offline(draft.identity_id)
        elif draft.type == "identity_online":
            self.correlator.online(draft.identity_id)
        elif draft.type == "service_session_opened":
            self.correlator.service_session(d["session_id"], d["login_id"])
        elif draft.type == "circuit_opened":
            self.open_circuits.add(d["circuit_id"])
        elif draft.type == "circuit_closed":
            # The controller often reports the same closure twice.
            if d["circuit_id"] not in self.open_circuits:
                raise Discard("circuit already closed or never seen open")
            self.open_circuits.remove(d["circuit_id"])

    def attribute(self, draft, record):
        """Identity: the one given by the source, else whoever holds the IP."""
        ip, details = draft.ip, draft.details
        if ip is None and "session_id" in details:
            ip = self.correlator.session_ip(details["session_id"])
        elif draft.type == "dial_denied":
            ip = self.correlator.login_ips.get(details["login_id"])
        if draft.identity_id is not None:
            ids = [draft.identity_id]
        elif draft.gateway is not None:
            # A gateway enrolled again has a new id: the last one is current.
            ids = [i for i, name in self.names.items() if name == draft.gateway][-1:]
        elif ip is not None:
            ids = self.correlator.identities(ip)
        else:
            ids = []
        identity_id = None
        if not ids:
            attribution = UNKNOWN
        elif len(ids) == 1:
            attribution, identity_id = RESOLVED, ids[0]
        else:
            attribution = AMBIGUOUS
            details = {**details, "candidates": [self.names.get(i, i) for i in ids]}
        return Event(
            ts=draft.ts,
            source=record.source,
            type=draft.type,
            trust=draft.trust,
            attribution=attribution,
            identity=self.names.get(identity_id, identity_id),
            identity_id=identity_id,
            ip=ip,
            origin=record.path if record.line is None else f"{record.path}:{record.line}",
            details=details,
        )


# --- One parser per source: Record -> Draft, or Discard with a reason ---


def split_address(address):
    """"10.19.1.21:43052" -> ("10.19.1.21", 43052); some logins have no port."""
    ip, _, port = address.partition(":")
    return ip, int(port) if port else None


def parse_controller_event(record):
    e = record.data
    ts, kind = parse_time(e["timestamp"]), (e["namespace"], e["event_type"])

    if e["namespace"] == "edge.apiSessions":
        types = {"created": "login", "refreshed": "login_refreshed", "deleted": "login_closed"}
        if e["event_type"] in types:
            ip, port = split_address(e["ip_address"])
            return Draft(ts, types[e["event_type"]], identity_id=e["identity_id"], ip=ip,
                         details={"login_id": e["id"], "login_type": e["type"], "port": port})

    if kind == ("edge.sessions", "created"):
        return Draft(ts, "service_session_opened", identity_id=e["identity_id"],
                     details={"session_id": e["id"], "login_id": e["api_session_id"],
                              "session_type": e["session_type"], "service_id": e["service_id"]})

    if kind in (("fabric.circuits", "created"), ("fabric.circuits", "deleted")):
        details = {"circuit_id": e["circuit_id"], "session_id": e["client_id"],
                   "service_id": e["service_id"]}
        if e["event_type"] == "deleted":
            details["duration_s"] = e["duration"] / 1e9
        return Draft(ts, "circuit_opened" if e["event_type"] == "created" else "circuit_closed",
                     identity_id=e["tags"]["clientId"], details=details)

    if kind in (("sdk", "sdk-online"), ("sdk", "sdk-offline")):
        return Draft(ts, e["event_type"].replace("sdk-", "identity_"),
                     identity_id=e["identity_id"])

    raise Discard("unhandled event " + " ".join(kind))


def parse_controller_log(record):
    e = record.data
    reason = next((r for start, r in LOGIN_FAILURES.items()
                   if e.get("msg", "").startswith(start)), None)
    if reason is None:
        raise Discard("not about a failed login")
    # A refused login has the address in its context, a failed handshake outside.
    remote = e.get("remote") or e.get("changeContext", {}).get("src.remote")
    ip, port = split_address(remote) if remote else (None, None)
    details = {"reason": reason, "port": port}
    details |= {k: e[k] for k in ("error", "fingerprint", "username") if k in e}
    return Draft(parse_time(e["time"]), "login_failed", identity_id=e.get("identityId"),
                 ip=ip, details=details)


def parse_zeek_modbus(record):
    r = record.data
    # "WRITE" first: READ_WRITE_MULTIPLE_REGISTERS also writes.
    if "WRITE" in r["func"]:
        type_ = "modbus_write"
    elif r["func"].startswith("READ_"):
        type_ = "modbus_read"
    else:
        type_ = "modbus_other"
    details = {"port": int(r["id.orig_p"]), "connection": r["uid"],
               "func": r["func"], "pdu": r["pdu_type"]}
    if r["exception"] != "-":
        details["exception"] = r["exception"]
    return Draft(float(r["ts"]), type_, ip=r["id.orig_h"], details=details)


def parse_zeek_conn(record):
    r = record.data
    if r["proto"] != "tcp" or r["id.resp_p"] != MODBUS_PORT:
        raise Discard("not a TCP connection to the Modbus port")
    if r["conn_state"] == "S1":
        # Zeek writes these when it stops: the connection had not ended.
        raise Discard("connection still open when Zeek stopped following it")
    # ts is the start of the connection; the event is its end.
    duration = 0.0 if r["duration"] == "-" else float(r["duration"])
    return Draft(float(r["ts"]) + duration, "modbus_connection_closed", ip=r["id.orig_h"],
                 details={"port": int(r["id.orig_p"]), "connection": r["uid"],
                          "duration_s": duration, "state": r["conn_state"]})


def parse_osquery(record):
    r = record.data
    if r.get("name") == "processes":
        type_, key, fields = "osquery_processes", "processes", PROCESS_FIELDS
    elif r.get("name") == "modbus_sockets":
        type_, key, fields = "osquery_modbus_sockets", "sockets", SOCKET_FIELDS
    else:
        raise Discard(f"unhandled query {r.get('name')}")
    rows = [{k: row.get(k) for k in fields} for row in r["snapshot"]]
    # The gateway is the directory only it can write to. hostIdentifier is
    # whatever the gateway says, so it is only kept for comparison.
    return Draft(float(r["unixTime"]), type_, trust=DECLARED, gateway=record.path.split("/")[-2],
                 details={"host_identifier": r["hostIdentifier"], key: rows})


def parse_management(record):
    r = record.data
    if "denial" in r:
        d = r["denial"]
        checks = [{"name": c["postureCheckName"], "type": c["postureCheckType"],
                   "expected": c["expectedValue"], "actual": c["actualValue"]}
                  for policy in d["policyFailures"] for c in policy["checks"]]
        # Denied by the controller, but because of what the gateway declared.
        return Draft(parse_time(d["when"]), "dial_denied", trust=DECLARED,
                     identity_id=r["identity_id"],
                     details={"login_id": d["apiSessionId"], "service": d["serviceName"],
                              "checks": checks})
    # The fields that are false or empty may be left out of the answer.
    processes = [{"check_id": p["postureCheckId"], "running": p.get("isRunning", False),
                  "hash": p.get("binaryHash", ""), "updated": parse_time(p["lastUpdatedAt"])}
                 for p in r["posture"]["processes"] or []]
    # The posture as it was when read. "updated" only moves when it changes.
    return Draft(r["read_at"], "posture_reported", trust=DECLARED,
                 identity_id=r["identity_id"], details={"processes": processes})


def parse(record):
    # osquery's lines are written by the gateway: a compromised one must not be
    # able to stop the TrustEngine with a record that makes no sense.
    try:
        draft = PARSERS[record.source](record)
    except (KeyError, ValueError, TypeError, AttributeError):
        raise Discard("malformed record") from None
    if not 0 <= draft.ts < float("inf"):
        raise Discard("malformed record")
    return draft


PARSERS = {
    "controller-events": parse_controller_event,
    "controller-log": parse_controller_log,
    "zeek-modbus": parse_zeek_modbus,
    "zeek-conn": parse_zeek_conn,
    "osquery": parse_osquery,
    "management-api": parse_management,
}
