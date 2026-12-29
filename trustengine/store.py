"""State store: what the TrustEngine knows, kept in an SQLite file.

Two kinds of content:

  - the history, for the administrator: every fact found (with its class under
    the policy), every decision with its reason, every action on OpenZiti, and
    the current level of each identity, every request of the administrator;
  - the checkpoint: the state of every component (where each log was read up
    to, IP/identity bindings, events still waiting, the detector's windows,
    the evaluator's standings), so that after a restart the TrustEngine goes
    on from where it stopped instead of from the start of the logs.

Everything about a cycle is written in one transaction: after a crash the
file holds either the whole cycle or none of it, never a checkpoint that
does not match the history. The actions come after it and are written on their
own: a decision is always saved before anything is done about it.

No session token is ever stored: events do not carry them, and the records
waiting in the normalizer are saved without their raw content.
"""

import json
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    cycle REAL NOT NULL,        -- first cycle in which it was found
    last_cycle REAL NOT NULL,   -- last one, without interruptions
    cycles INTEGER NOT NULL,    -- how many cycles it lasted
    kind TEXT NOT NULL,
    class TEXT NOT NULL,        -- hard, soft, alert or ignore, under the policy in use
    identity TEXT,              -- NULL for facts about an IP with no identity
    first_ts REAL NOT NULL,
    last_ts REAL NOT NULL,
    count INTEGER NOT NULL,     -- events behind it, the most in one cycle
    trust TEXT NOT NULL,
    origins TEXT NOT NULL,      -- JSON list of "file:line", from the first cycle
    details TEXT NOT NULL       -- JSON object, from the last cycle
);
CREATE INDEX IF NOT EXISTS findings_last_cycle ON findings (last_cycle);
CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY,
    cycle REAL NOT NULL,
    identity TEXT NOT NULL,
    old_level INTEGER NOT NULL,
    new_level INTEGER NOT NULL,
    reason TEXT NOT NULL,
    findings TEXT NOT NULL      -- JSON list of the facts behind it
);
CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY,
    ts REAL NOT NULL,           -- when it was asked to the controller
    identity TEXT NOT NULL,
    action TEXT NOT NULL,
    error TEXT                  -- NULL: done
);
CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY,
    ts REAL NOT NULL,           -- when the administrator asked for the restore
    identity TEXT NOT NULL,
    level INTEGER NOT NULL,     -- the level the administrator saw
    note TEXT NOT NULL,
    done REAL,                  -- cycle that handled it, NULL: still waiting
    outcome TEXT                -- "applied", or why it was refused
);
CREATE TABLE IF NOT EXISTS mode (
    mode TEXT NOT NULL          -- one row: observe or active, set at the first start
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


def fact_key(kind, cls, identity, trust, details):
    """What makes two findings of consecutive cycles the same fact going on."""
    return kind, cls, identity, trust, details.get("ip"), details.get("query")


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.executescript(SCHEMA)

    def check_mode(self, mode):
        """A store belongs to one mode, the one it was created in.

        Levels decided while observing were never applied: applying them later
        could delete an identity because of old evidence.
        """
        with self.db:
            self.db.execute("INSERT INTO mode SELECT ? WHERE NOT EXISTS (SELECT * FROM mode)",
                            (mode,))
        [saved] = self.db.execute("SELECT mode FROM mode").fetchone()
        if saved != mode:
            self.close()
            raise ValueError(f"this state was created in {saved} mode, not {mode}: "
                             "start again from a new state (docker compose down -v)")

    def save_actions(self, actions):
        with self.db:
            self.db.executemany(
                "INSERT INTO actions (ts, identity, action, error) VALUES (?, ?, ?, ?)",
                [(a.ts, a.identity, a.action, a.error) for a in actions])

    # --- the administrator's requests ---

    def add_request(self, ts, identity, level, note):
        with self.db:
            self.db.execute("INSERT INTO requests (ts, identity, level, note) VALUES (?, ?, ?, ?)",
                            (ts, identity, level, note))

    def pending_requests(self):
        return self.db.execute("SELECT id, identity, level, note FROM requests"
                               " WHERE done IS NULL ORDER BY id").fetchall()

    def refuse_request(self, request_id, now, reason):
        with self.db:
            self.close_request(request_id, now, f"refused: {reason}")

    def close_request(self, request_id, now, outcome):
        self.db.execute("UPDATE requests SET done = ?, outcome = ? WHERE id = ?",
                        (now, outcome, request_id))

    def close(self):
        self.db.close()

    def save_cycle(self, now, findings, classify, decisions, components, request_id=None):
        """Writes one cycle: its facts, its decisions and every component's state.

        classify: finding -> class under the policy.
        components: name -> object with to_state().
        request_id: the administrator's request the decision answers, if any.
        """
        with self.db:   # one transaction: all of it or nothing
            if request_id is not None:
                self.close_request(request_id, now, "applied")
            self.save_findings(findings, classify)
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

    def save_findings(self, findings, classify):
        """One row per fact: a fact that goes on from the previous cycle updates its row.

        The detector reports a lasting fact in every cycle; a row for each
        would grow the file without saying anything new.
        """
        [previous] = self.db.execute("SELECT MAX(cycle) FROM checkpoint").fetchone()
        going_on = {}
        for row, kind, cls, identity, trust, details in self.db.execute(
                "SELECT id, kind, class, identity, trust, details FROM findings"
                " WHERE last_cycle = ?", (previous,)):
            going_on[fact_key(kind, cls, identity, trust, json.loads(details))] = row
        for f in findings:
            cls, details = classify(f), json.dumps(f.details)
            row = going_on.pop(fact_key(f.kind, cls, f.identity, f.trust, f.details), None)
            if row is not None:
                self.db.execute(
                    "UPDATE findings SET last_cycle = ?, cycles = cycles + 1,"
                    " last_ts = MAX(last_ts, ?), count = MAX(count, ?), details = ? WHERE id = ?",
                    (f.cycle, f.last_ts, f.count, details, row))
            else:
                self.db.execute(
                    "INSERT INTO findings (cycle, last_cycle, cycles, kind, class, identity,"
                    " first_ts, last_ts, count, trust, origins, details)"
                    " VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (f.cycle, f.cycle, f.kind, cls, f.identity, f.first_ts, f.last_ts, f.count,
                     f.trust, json.dumps(list(f.origins)), details))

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
