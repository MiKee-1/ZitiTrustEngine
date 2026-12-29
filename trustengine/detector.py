"""Detector: finds the relevant facts in the stream of normalized events.

A fact says that something happened, to whom, when, and from which log lines.
It does not say what to do about it: whether a fact is hard evidence, a soft
signal or only an alert is decided by the policy, in the evaluator.

The detector is called once per polling cycle with the cycle's time and its
new events (in time order), and returns that cycle's facts. Conditions that
last, such as a clone still active, are reported again in every cycle in
which they hold and new activity was seen: the evaluator needs to know that
they continue.

Facts:
  modbus_write              a Modbus write request from an identity's IP
  cloned_identity           two or more IPs of one identity active together
  sends_without_reads       circuits from an IP that has stopped reading Modbus
  rhythm                    more Modbus reads or circuits than expected
  second_modbus_connection  two Modbus connections in use together from the same IP
  osquery_missing           osquery snapshots stopped, or never came, while the identity is active
  posture_contradiction     posture says the poller runs, osquery shows it does not
  native_denial             a dial denied by OpenZiti's own posture check
  unattributed_modbus       Modbus from an IP with no identity, or more than one
  login_failed              a failed login that is not known noise
  admin_login_unexpected_network  an admin login from outside the expected networks

All thresholds come from the [detector] section of the policy.
"""

import ipaddress
from dataclasses import asdict, dataclass, field

from trustengine.events import DECLARED, OBSERVED, RESOLVED

MAX_ORIGINS = 20   # log lines kept per fact: enough to check it by hand


@dataclass(frozen=True)
class Finding:
    kind: str                 # which fact, e.g. "modbus_write"
    identity: str | None      # identity name; None for facts about an unknown IP
    cycle: float              # time of the cycle that found it
    first_ts: float           # time of the first and last event behind it
    last_ts: float
    count: int                # events behind it
    trust: str                # OBSERVED only if every event behind it is observed
    origins: tuple = ()       # log lines, "file:line"
    details: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


class Collect:
    """Gathers the events of one fact during a cycle."""

    def __init__(self):
        self.events = []
        self.details = {}

    def add(self, event, **details):
        self.events.append(event)
        self.details.update(details)

    def finding(self, kind, identity, cycle):
        ts = [e.ts for e in self.events]
        trust = OBSERVED if all(e.trust == OBSERVED for e in self.events) else DECLARED
        return Finding(kind, identity, cycle, min(ts), max(ts), len(self.events), trust,
                       tuple(e.origin for e in self.events[:MAX_ORIGINS]), dict(self.details))


def in_networks(ip, networks):
    try:
        address = ipaddress.ip_address(ip)
    except (TypeError, ValueError):
        return False
    return any(address in ipaddress.ip_network(n) for n in networks)


def is_request(event):
    # Zeek writes one line for the request and one for the response.
    return event.details.get("pdu") == "REQ"


class Detector:
    def __init__(self, config, admins=()):
        self.config = config
        self.admins = admins                 # names of the admin identities
        # Everything below is plain dicts and lists, so it can be saved as JSON.
        self.activity = {}       # identity -> ip -> [active since, last activity]
        self.last_read = {}      # ip -> time of its last Modbus read
        self.sending = {}        # identity -> ip -> {"circuits": n, "first": ts}
        # Below, [time, origin] pairs: what a fact needs to point at its log lines.
        self.ports = {}          # identity -> ip -> port -> [first request, last request, origin]
        self.reads = {}          # identity -> reads in the rhythm window
        self.circuits = {}       # identity -> circuits in the rhythm window
        self.osquery = {}        # identity -> its last osquery snapshot
        self.posture = {}        # identity -> last posture: running, updated, read
        self.no_poller = {}      # identity -> query -> snapshots in a row without the poller

    # --- the cycle ---

    def cycle(self, now, events):
        facts = {}   # (kind, identity, ip) -> Collect

        def note(kind, identity, event, **details):
            # One fact per kind, identity and IP: Modbus from two unknown IPs
            # is two facts, not one.
            key = (kind, identity, details.get("ip"))
            facts.setdefault(key, Collect()).add(event, **details)

        for e in events:
            self.observe(e, note)
        findings = [c.finding(kind, identity, now) for (kind, identity, _), c in facts.items()]
        findings += self.check_state(now)
        return sorted(findings, key=lambda f: (f.first_ts, f.kind))

    def observe(self, e, note):
        """Updates the state with one event and notes the facts it shows at once."""
        cfg = self.config
        who = e.identity if e.attribution == RESOLVED else None

        if e.type == "login_failed":
            # Our own admin tools fail a TLS handshake at every login from the it
            # network: known noise.
            noise = (e.details.get("reason") == "TLS handshake failed"
                     and in_networks(e.ip, cfg["it_networks"]))
            if not noise:
                note("login_failed", e.identity, e, ip=e.ip, reason=e.details.get("reason"))
            return

        if e.type == "login" and who in self.admins and not in_networks(e.ip, cfg["it_networks"]):
            note("admin_login_unexpected_network", who, e, ip=e.ip)

        if e.type.startswith("osquery_") and who is not None:
            self.osquery[who] = [e.ts, e.origin]
            self.check_snapshot(e, who)
            return

        if e.type == "posture_reported" and who is not None:
            processes = e.details["processes"]
            self.posture[who] = {"running": any(p["running"] for p in processes),
                                 "updated": max((p["updated"] for p in processes), default=e.ts),
                                 "read": e.ts}
            return

        if e.type == "dial_denied" and who is not None:
            # Already handled by OpenZiti: only recorded.
            note("native_denial", who, e, ip=e.ip,
                 checks=sorted({c["name"] for c in e.details["checks"]}))
            return

        if e.type == "modbus_connection_closed":
            for per_ip in self.ports.values():
                per_ip.get(e.ip, {}).pop(str(e.details["port"]), None)
            return

        modbus = e.type in ("modbus_read", "modbus_write", "modbus_other") and is_request(e)
        if modbus:
            if who is None:
                note("unattributed_modbus", None, e, ip=e.ip, attribution=e.attribution,
                     candidates=e.details.get("candidates", []))
                return
            if e.type == "modbus_write":
                note("modbus_write", who, e, ip=e.ip, func=e.details["func"])
            ports = self.ports.setdefault(who, {}).setdefault(e.ip, {})
            port = str(e.details["port"])
            ports[port] = [ports.get(port, [e.ts])[0], e.ts, e.origin]
            if e.type == "modbus_read":
                self.last_read[e.ip] = e.ts
                # Reading again ends any "sending without reading" from this IP.
                for per_ip in self.sending.values():
                    per_ip.pop(e.ip, None)
                self.reads.setdefault(who, []).append([e.ts, e.origin])

        if e.type == "circuit_opened" and who is not None:
            self.circuits.setdefault(who, []).append([e.ts, e.origin])
            if e.ip is not None:
                self.check_sending(e, who, note)

        # Activity from an IP: a login, a Modbus request or a circuit.
        if who is not None and e.ip is not None and (modbus or e.type in ("login", "circuit_opened")):
            self.check_clone(e, who, note)

    def check_clone(self, e, who, note):
        """Two IPs of the same identity both in use within `inactivity_s`.

        A login alone does not end when the clone leaves (sdk-offline is per
        identity, so it never comes while the real gateway is online): what
        counts is recent activity, so a clone gone quiet stops counting.

        Only the activity of the IP that joined later makes the fact: the
        gateway that simply keeps working is not new evidence.
        """
        window = self.config["cloned_identity"]["inactivity_s"]
        ips = self.activity.setdefault(who, {})   # ip -> [active since, last activity]
        since, last = ips.get(e.ip, (e.ts, e.ts))
        if e.ts - last > window:
            since = e.ts   # quiet for too long: active again from now
        ips[e.ip] = [since, e.ts]
        others = [s for ip, (s, l) in ips.items() if ip != e.ip and e.ts - l <= window]
        if others and since > min(others):
            active = sorted(ip for ip, (_, l) in ips.items() if e.ts - l <= window)
            note("cloned_identity", who, e, ips=active)

    def check_sending(self, e, who, note):
        """Circuits from an IP that has not read Modbus for at least `min_s`.

        Measured over several cycles, not circuit by circuit: right after a
        poller stops, a few circuits without reads are normal.
        """
        cfg = self.config["sends_without_reads"]
        s = self.sending.setdefault(who, {}).setdefault(e.ip, {"circuits": 0, "first": e.ts})
        s["circuits"] += 1
        since = self.last_read.get(e.ip, s["first"])
        if s["circuits"] >= cfg["min_circuits"] and e.ts - since >= cfg["min_s"]:
            note("sends_without_reads", who, e, ip=e.ip, last_read=self.last_read.get(e.ip),
                 circuits_since=s["circuits"])

    def check_snapshot(self, e, who):
        """Keeps the snapshots, consecutive per query, that do not show the poller."""
        cfg = self.config["posture_contradiction"]
        if e.type == "osquery_processes":
            shown = any(p["path"] == cfg["process"] for p in e.details.get("processes", []))
        else:
            shown = any(s["state"] == "ESTABLISHED" and s["remote_port"] == cfg["modbus_port"]
                        for s in e.details.get("sockets", []))
        missing = self.no_poller.setdefault(who, {})
        if shown:
            missing.pop(e.type, None)
        else:
            missing[e.type] = (missing.get(e.type, []) + [[e.ts, e.origin]])[-MAX_ORIGINS:]

    def check_state(self, now):
        """Facts about what has been going on, rather than about a single event."""
        cfg = self.config
        found = []

        def finding(kind, who, items, trust=OBSERVED, **details):
            """items: the [time, origin] pairs behind the fact."""
            times = [t for t, _ in items]
            found.append(Finding(kind, who, now, min(times), max(times), len(items), trust,
                                 tuple(o for _, o in items[-MAX_ORIGINS:]), details))

        # Rhythm: reads and circuits per identity in the last `window_s`.
        r = cfg["rhythm"]
        limit = r["window_s"] / r["expected_interval_s"] * r["factor"]
        for per_identity in (self.reads, self.circuits):
            for who in per_identity:
                per_identity[who] = [i for i in per_identity[who] if now - i[0] <= r["window_s"]]
        for who in sorted(set(self.reads) | set(self.circuits)):
            counts = {"reads": self.reads.get(who, []), "circuits": self.circuits.get(who, [])}
            over = {name: items for name, items in counts.items() if len(items) > limit}
            if over:
                finding("rhythm", who, sorted(sum(over.values(), [])), limit=limit,
                        window_s=r["window_s"], **{n: len(i) for n, i in counts.items()})

        # Second connection: two ports of an IP in use over the same period, the
        # older one still sending after the newer one started. Two ports are not
        # enough: after a poller restart the end of the old connection is only
        # known about 6 s later, when Zeek writes it in conn.log.
        window = cfg["second_modbus_connection"]["window_s"]
        for who, per_ip in self.ports.items():
            for ip, ports in per_ip.items():
                for port in [p for p, (_, last, _) in ports.items() if now - last > window]:
                    del ports[port]
                together = {p for p, (first, last, _) in ports.items()
                            for q, (first_q, last_q, _) in ports.items()
                            if p != q and first <= last_q and first_q <= last}
                if together:
                    finding("second_modbus_connection", who,
                            sorted([ports[p][1], ports[p][2]] for p in together),
                            ip=ip, ports=sorted(together, key=int))

        # osquery stopped, counted only while the identity is active.
        after = cfg["osquery_missing"]["after_s"]
        inactivity = cfg["cloned_identity"]["inactivity_s"]
        for who, last in self.osquery.items():
            active = any(now - l <= inactivity for _, l in self.activity.get(who, {}).values())
            if active and now - last[0] > after:
                # Built on the absence of what the gateway declares.
                finding("osquery_missing", who, [last], trust=DECLARED, after_s=after)

        # osquery never seen: a longer time, since it may start after the gateway.
        after_never = cfg["osquery_missing"]["never_seen_s"]
        for who, ips in self.activity.items():
            since = [s for s, l in ips.values() if now - l <= inactivity]
            if who not in self.osquery and since and now - min(since) > after_never:
                latest = (self.reads.get(who) or self.circuits.get(who) or [[min(since), "-"]])[-1]
                finding("osquery_missing", who, [latest], trust=DECLARED, never_seen=True,
                        active_since=min(since))

        # Posture against osquery. Only the snapshots between the last change of
        # the posture and its last reading: the posture was "running" all that
        # time, so a poller that has just stopped or started is not mistaken
        # for a contradiction.
        needed = cfg["posture_contradiction"]["snapshots"]
        for who, posture in self.posture.items():
            if not posture["running"]:
                continue
            for query, snapshots in self.no_poller.get(who, {}).items():
                during = [s for s in snapshots if posture["updated"] < s[0] <= posture["read"]]
                if len(during) >= needed and now - during[-1][0] <= after:
                    finding("posture_contradiction", who, during, trust=DECLARED, query=query)
        return found

    # --- saving and restoring ---

    STATE = ("activity", "last_read", "sending", "ports", "reads", "circuits", "osquery",
             "posture", "no_poller")

    def to_state(self):
        return {name: getattr(self, name) for name in self.STATE}

    def from_state(self, state):
        for name in self.STATE:
            setattr(self, name, state[name])
