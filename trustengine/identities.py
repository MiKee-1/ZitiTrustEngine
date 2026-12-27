"""The identities known to the TrustEngine: names, roles, who is an admin.

One object shared by every component and updated in place, so an identity
created or changed while the TrustEngine runs is seen by all of them at once.
The list comes from the Management API, or from an archived export in replay.
"""


class Identities:
    def __init__(self, found=None):
        self.names = {}       # identity id -> name
        self.roles = {}       # name -> role attributes
        self.admins = set()   # names of the admin identities
        self.update(found or {})

    def update(self, found):
        """found: id -> {"name", "roles", "admin"}.

        Identities no longer in the list are kept: events about them may still
        be on their way, and a deleted gateway must not lose its trust level.
        """
        for identity_id, i in found.items():
            self.names[identity_id] = i["name"]
            self.roles[i["name"]] = i["roles"]
            if i["admin"]:
                self.admins.add(i["name"])
            else:
                self.admins.discard(i["name"])

    def to_state(self):
        return {"names": self.names, "roles": self.roles, "admins": sorted(self.admins)}

    def from_state(self, state):
        # In place: the other components hold references to these objects.
        for mine, saved in ((self.names, state["names"]), (self.roles, state["roles"])):
            mine.clear()
            mine.update(saved)
        self.admins.clear()
        self.admins.update(state["admins"])
