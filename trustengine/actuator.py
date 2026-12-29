"""Actuator: makes OpenZiti match the trust levels decided by the evaluator.

It does not follow the single decisions: in every cycle it compares the level
of each identity with what is on the controller, and acts on the difference.
So an action that failed, was interrupted by a stop or was undone by someone
else is simply done again in the next cycle, and a difference that is gone is
the check that the action worked.

What each action of the policy means:
  none        the identity has the access role. Only the actuator gives it, so a
              new identity has no access until its level has been looked at;
  quarantine  the access role is replaced by the quarantine one, which no dial
              policy and no edge router policy includes, and its open circuits
              are closed. The identity stays logged in and can be observed;
  delete      the identity is deleted and its open circuits are closed.

A deleted gateway that enrolls again has the same name and a new id. Only the
ids known when the block was decided are deleted, and they are deleted even if
the gateway has been restored in the meantime. A new id is kept in quarantine
until the administrator restores the gateway.

Restoring a blocked gateway also creates its new identity, unless there is one
already. It cannot be used until the gateway enrolls with its one-time token,
which the administrator takes there (see trustengine.admin).
"""

import http.client
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class Action:
    ts: float                  # when it was asked to the controller
    identity: str
    action: str
    error: str | None = None   # None: done


class Actuator:
    def __init__(self, client, policy):
        self.client = client
        self.levels = policy["levels"]
        self.scope = set(policy["scope"]["roles"])
        self.access_role = policy["actuator"]["access_role"]
        self.quarantine_role = policy["actuator"]["quarantine_role"]
        self.blocked = {}       # identity name -> ids to delete

    def note(self, decisions, names):
        """Remembers which ids a block is about; names: identity id -> name.

        Called before the cycle is saved, so the ids are saved with the decision.
        """
        for d in decisions:
            if self.levels[d.new_level]["action"] == "delete":
                self.blocked[d.identity] = [i for i, name in names.items() if name == d.identity]

    def act(self, level_of, present):
        """Returns the actions done or failed.

        level_of: identity name -> level.
        present: identity id -> {"name", "roles", "admin"} on the controller in
        this cycle, None if it could not be read: then nothing is done.
        """
        if present is None:
            return []
        done = []
        for name, ids in list(self.blocked.items()):
            for identity_id in ids:
                if identity_id in present:
                    self.attempt(done, name, "identity deleted",
                                 self.client.delete_identity, identity_id)
                self.close_circuits(done, name, identity_id)
            # Restored: the old ids are forgotten only once they are gone.
            if self.action(level_of, name) != "delete" and not set(ids) & set(present):
                if any(i["name"] == name for i in present.values()):
                    del self.blocked[name]
                else:   # next cycle it is there, or it is tried again
                    self.attempt(done, name, "new identity created, to be enrolled",
                                 self.client.create_identity, name, sorted(self.scope))
        for identity_id, i in present.items():
            if (i["admin"] or not self.scope & set(i["roles"])
                    or identity_id in self.blocked.get(i["name"], ())):
                continue
            action = self.action(level_of, i["name"])
            # "delete" here: the new identity of a gateway that is still blocked.
            if action in ("quarantine", "delete"):
                self.set_role(done, identity_id, i, self.quarantine_role)
                # After the role: no new circuit can be opened in between.
                self.close_circuits(done, i["name"], identity_id)
            elif action == "none":
                self.set_role(done, identity_id, i, self.access_role)
        return done

    def action(self, level_of, name):
        return self.levels[level_of(name)]["action"]

    def set_role(self, done, identity_id, identity, role):
        """Swaps the access and the quarantine role; the other roles stay."""
        ours = {self.access_role, self.quarantine_role}
        if ours & set(identity["roles"]) != {role}:
            roles = [r for r in identity["roles"] if r not in ours] + [role]
            self.attempt(done, identity["name"], f"role set to {role}",
                         self.client.set_roles, identity_id, roles)

    def close_circuits(self, done, name, identity_id):
        for circuit in self.attempt(done, name, None, self.client.open_circuits, identity_id) or ():
            self.attempt(done, name, f"circuit {circuit} closed", self.client.close_circuit, circuit)

    def attempt(self, done, name, action, call, *args):
        """One call: a failure is recorded and does not stop the others.

        action: what the call does, None if it only reads (recorded if it fails).
        """
        ts = time.time()
        try:
            result = call(*args)
        except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError) as e:
            done.append(Action(ts, name, action or "open circuits read", f"{type(e).__name__}: {e}"))
            return None
        if action is not None:
            done.append(Action(ts, name, action))
        return result

    # --- saving and restoring ---

    def to_state(self):
        return {"blocked": self.blocked}

    def from_state(self, state):
        self.blocked = state["blocked"]
