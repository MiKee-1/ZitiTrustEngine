"""State store: what the TrustEngine knows, kept in an SQLite file.

Two kinds of content:

  - the history, for the administrator and for the thesis: every fact found
    (with its class under the policy), every decision with its reason, and the
    current level of each identity;
  - the checkpoint: the state of every component (where each log was read up
    to, IP/identity bindings, events still waiting, the detector's windows,
    the evaluator's standings), so that after a restart the TrustEngine goes
    on from where it stopped instead of from the start of the logs.

Everything about a cycle is written in one transaction: after a crash the
file holds either the whole cycle or none of it, never a checkpoint that
does not match the history.

No session token is ever stored: events do not carry them, and the records
waiting in the normalizer are saved without their raw content.
"""

import json
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    cycle REAL NOT NULL,
    kind TEXT NOT NULL,
    class TEXT NOT NULL,        -- hard, soft, alert or ignore, under the policy in use
    identity TEXT,              -- NULL for facts about an IP with no identity
    first_ts REAL NOT NULL,
    last_ts REAL NOT NULL,
    count INTEGER NOT NULL,
    trust TEXT NOT NULL,
    origins TEXT NOT NULL,      -- JSON list of "file:line"
    details TEXT NOT NULL       -- JSON object
);
CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY,
    cycle REAL NOT NULL,
    identity TEXT NOT NULL,
    old_level INTEGER NOT NULL,
    new_level INTEGER NOT NULL,
    reason TEXT NOT NULL,
    findings TEXT NOT NULL      -- JSON list of the facts behind it
);
CREATE TABLE IF NOT EXISTS levels (
    identity TEXT PRIMARY KEY,
    level INTEGER NOT NULL,
    since REAL NOT NULL,
    reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS checkpoint (
    component TEXT PRIMARY KEY,
    cycle REAL NOT NULL,
    state TEXT NOT NULL         -- JSON, from the component's to_state()
);
"""


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.executescript(SCHEMA)

    def close(self):
        self.db.close()

    def save_cycle(self, now, findings, classify, decisions, components):
        """Writes one cycle: its facts, its decisions and every component's state.

        classify: finding -> class under the policy.
        components: name -> object with to_state().
        """
        with self.db:   # one transaction: all of it or nothing
            self.db.executemany(
                "INSERT INTO findings (cycle, kind, class, identity, first_ts, last_ts, count,"
                " trust, origins, details) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [(f.cycle, f.kind, classify(f), f.identity, f.first_ts, f.last_ts, f.count,
                  f.trust, json.dumps(list(f.origins)), json.dumps(f.details)) for f in findings])
            for d in decisions:
                self.db.execute(
                    "INSERT INTO decisions (cycle, identity, old_level, new_level, reason, findings)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (d.cycle, d.identity, d.old_level, d.new_level, d.reason, json.dumps(d.findings)))
                self.db.execute(
                    "INSERT OR REPLACE INTO levels (identity, level, since, reason) VALUES (?, ?, ?, ?)",
                    (d.identity, d.new_level, d.cycle, d.reason))
            self.db.executemany(
                "INSERT OR REPLACE INTO checkpoint (component, cycle, state) VALUES (?, ?, ?)",
                [(name, now, json.dumps(c.to_state())) for name, c in components.items()])

    def load_checkpoint(self, components):
        """Restores every component from the last checkpoint.

        Returns the time of the last saved cycle, or None if there is none
        (a new store: the components keep their initial state).
        """
        rows = {name: (cycle, state) for name, cycle, state in
                self.db.execute("SELECT component, cycle, state FROM checkpoint")}
        if not rows:
            return None
        missing = set(components) - set(rows)
        if missing:
            raise ValueError(f"checkpoint without {sorted(missing)}: not from this TrustEngine")
        for name, component in components.items():
            component.from_state(json.loads(rows[name][1]))
        return max(cycle for cycle, _ in rows.values())

    # --- reading the history ---

    def levels(self):
        """identity -> (level, since, reason), for those that ever changed."""
        return {i: (lvl, since, reason) for i, lvl, since, reason in
                self.db.execute("SELECT identity, level, since, reason FROM levels ORDER BY identity")}

    def decisions(self, identity=None):
        query = "SELECT cycle, identity, old_level, new_level, reason FROM decisions"
        args = ()
        if identity is not None:
            query, args = query + " WHERE identity = ?", (identity,)
        return list(self.db.execute(query + " ORDER BY id", args))
