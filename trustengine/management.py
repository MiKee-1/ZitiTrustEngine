"""Management API: the client, and the collector that reads through it.

The collector only reads: identities, declared posture, denied dials. Denied
dials and posture are in no log file, this API is the only place where they
show up. Both rest on what the gateway says about itself, so their events are
"declared".

The client also has the calls that change something on OpenZiti: roles, open
circuits, identities. When to use them is not decided here.

Limits of the API, found on controller 1.6.19:
  - it keeps the last 100 denied dials per identity, and loses them when the
    controller restarts: they must be read often;
  - every reading of the posture leaves three errors in the controller's log
    ("could not convert posture data"), so it is read less often;
  - the gateways' sessions (OIDC) are not listed and cannot be closed; their
    open circuits can, through the fabric API on the same port.
"""

import http.client
import json
import ssl
import urllib.error
import urllib.request

from trustengine.collectors import Record

EDGE = "/edge/management/v1"
FABRIC = "/fabric/v1"
TIMEOUT_S = 5
POSTURE_EVERY = 3    # polls: the posture is read once every this many


class ManagementClient:
    """One admin session, reused: every login leaves an event in the logs."""

    def __init__(self, url, username, password, ca_file=None):
        self.url = url.rstrip("/")
        self.credentials = {"username": username, "password": password}
        # The password goes through this connection: the controller's
        # certificate is always checked.
        self.context = ssl.create_default_context(cafile=ca_file)
        self.token = None

    def request(self, method, path, body=None):
        """One call; `path` starts with EDGE or FABRIC. Returns the answer's data."""
        headers = {"Content-Type": "application/json"}
        if self.token is not None:
            headers["zt-session"] = self.token
        request = urllib.request.Request(
            self.url + path, method=method, headers=headers,
            data=None if body is None else json.dumps(body).encode())
        context = self.context if self.url.startswith("https:") else None
        with urllib.request.urlopen(request, timeout=TIMEOUT_S, context=context) as response:
            return json.load(response)["data"]

    def login(self):
        self.token = None
        self.token = self.request("POST", EDGE + "/authenticate?method=password",
                                  self.credentials)["token"]

    def call(self, method, path, body=None):
        """A request with the admin session, opened or renewed when needed."""
        if self.token is None:
            self.login()
        try:
            return self.request(method, path, body)
        except urllib.error.HTTPError as e:
            if e.code != 401:
                raise
        # The session expired (30 minutes unused, or a controller restart).
        self.login()
        return self.request(method, path, body)

    def get(self, path):
        return self.call("GET", EDGE + path)

    # --- calls that change something ---

    def set_roles(self, identity_id, roles):
        """Replaces all the role attributes of an identity."""
        self.call("PATCH", f"{EDGE}/identities/{identity_id}", {"roleAttributes": roles})

    def open_circuits(self, identity_id):
        """Ids of the circuits this identity has open now."""
        circuits = self.call("GET", FABRIC + "/circuits?limit=500")
        return [c["id"] for c in circuits if (c.get("tags") or {}).get("clientId") == identity_id]

    def close_circuit(self, circuit_id):
        self.delete(f"{FABRIC}/circuits/{circuit_id}", {"immediate": True})

    def create_identity(self, name, roles):
        """A new identity with a one-time enrollment token, see `enrollment_token`."""
        self.call("POST", EDGE + "/identities", {
            "name": name, "type": "Default", "isAdmin": False, "roleAttributes": roles,
            "enrollment": {"ott": True}})

    def delete_identity(self, identity_id):
        self.delete(f"{EDGE}/identities/{identity_id}")

    def delete(self, path, body=None):
        try:
            self.call("DELETE", path, body)
        except urllib.error.HTTPError as e:
            if e.code != 404:   # already gone is what we wanted
                raise


def enrollment_token(identity):
    """The token of an identity still to be enrolled, None once it has been used."""
    return ((identity.get("enrollment") or {}).get("ott") or {}).get("jwt")


class ManagementCollector:
    source = "management-api"

    def __init__(self, client, identities, roles):
        """roles: posture and denials are read for the identities with one of these."""
        self.client = client
        self.identities = identities
        self.roles = set(roles)
        self.error = None        # why the last poll failed, None if it did not
        self.present = None      # identities on the controller now, None if not read
        self.polls = 0
        self.seen = {}           # identity id -> denials in the last answer

    def poll(self, now):
        """Updates the identities; returns the new denials and the posture.

        An unreachable API does not stop the TrustEngine: the logs go on
        being read, with the identities already known.
        """
        records = []
        self.present = None
        try:
            self.read(now, records)
        except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError) as e:
            self.error = f"{type(e).__name__}: {e}"
        else:
            self.error = None
            self.polls += 1
        return records

    def read(self, now, records):
        found = {i["id"]: {"name": i["name"], "roles": i["roleAttributes"] or [],
                           "admin": bool(i["isAdmin"]), "token": enrollment_token(i)}
                 for i in self.client.get("/identities?limit=500")}
        self.identities.update(found)
        # Unlike `identities`, without the deleted ones; never saved, so the
        # enrollment tokens stay in memory only.
        self.present = found
        for identity_id, i in found.items():
            if not self.roles & set(i["roles"]):
                continue
            path = f"/identities/{identity_id}/failed-service-requests"
            denials = self.client.get(path)
            # The API always returns its whole list: only what was not in the
            # previous answer is new.
            keys = [f"{d['when']} {d['apiSessionId']} {d['serviceId']}" for d in denials]
            old = self.seen.get(identity_id, [])
            for key, denial in zip(keys, denials):
                if key not in old:
                    records.append(self.record(path, denial["when"], identity_id, denial=denial))
            self.seen[identity_id] = keys

            if self.polls % POSTURE_EVERY == 0:
                path = f"/identities/{identity_id}/posture-data"
                posture = self.client.get(path)
                records.append(self.record(path, now, identity_id, read_at=now, posture=posture))

    def record(self, path, when, identity_id, **data):
        # No line number here: the time says which entry or reading it was.
        return Record(self.source, f"management-api{path}@{when}", None,
                      {"identity_id": identity_id, **data})

    def to_state(self):
        """The session token is not saved: a restart logs in again."""
        return {"polls": self.polls, "seen": self.seen}

    def from_state(self, state):
        self.polls = state["polls"]
        self.seen = state["seen"]
