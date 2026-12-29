"""IP/identity correlator: which Ziti identity is behind an IP right now.

Zeek only sees IP addresses, the controller only reasons in identities. Updated
one event at a time:

  - a login binds its IP to the identity;
  - sdk-offline does not release it: a gateway cut off from the router goes
    offline and comes back without a new login, and what it does meanwhile
    (a quarantined gateway can still write to the plc) is still its own;
  - an IP changes hands when another identity logs in from it while the old one
    is offline. If the old one is still online, both hold it.

analysis/ip_identity.py releases the IP at sdk-offline instead: the two agree
as long as no gateway comes back without a login.

It has no clock: the answers refer to the last event given, so events must be
given in time order.

Known limit: sdk-offline is per identity. With a cloned identity it only comes
once both instances are gone, and the clone's IP stays bound after the clone has
left. A binding says who may be using an IP, not that someone still is.
"""


class Correlator:
    def __init__(self, names):
        self.names = names            # identity id -> name
        self.holders = {}             # ip -> set of identity ids logged in from it
        self.offline_ids = set()      # identities now offline
        self.login_ips = {}           # login (API session) id -> ip
        self.service_sessions = {}    # service session id -> login id

    def login(self, identity_id, ip, login_id):
        holders = self.holders.setdefault(ip, set())
        # When the lab is rebuilt from scratch the same gateway comes back from
        # the same IP under a new id: the old id no longer holds the IP.
        name = self.names.get(identity_id)
        if name is not None:
            holders -= {i for i in holders if self.names.get(i) == name}
        holders -= self.offline_ids
        holders.add(identity_id)
        self.offline_ids.discard(identity_id)
        self.login_ips[login_id] = ip

    def offline(self, identity_id):
        self.offline_ids.add(identity_id)

    def online(self, identity_id):
        self.offline_ids.discard(identity_id)

    def forget_unknown(self):
        """Releases the IPs of identities the controller does not have."""
        for holders in self.holders.values():
            holders.intersection_update(self.names)

    def service_session(self, session_id, login_id):
        self.service_sessions[session_id] = login_id

    def to_state(self):
        return {"holders": {ip: sorted(ids) for ip, ids in self.holders.items()},
                "offline": sorted(self.offline_ids), "login_ips": self.login_ips, "service_sessions": self.service_sessions}

    def from_state(self, state):
        self.holders = {ip: set(ids) for ip, ids in state["holders"].items()}
        self.offline_ids = set(state["offline"])
        self.login_ips = state["login_ips"]
        self.service_sessions = state["service_sessions"]

    def identities(self, ip):
        """Ids of the identities logged in from this IP: none, one or more."""
        return sorted(self.holders.get(ip, ()))

    def session_ip(self, session_id):
        """IP of the login behind a service session, None if it was not seen.

        Circuits carry no IP, only the service session they belong to. This is
        what tells a gateway's circuits from those of its clone.
        """
        return self.login_ips.get(self.service_sessions.get(session_id))
