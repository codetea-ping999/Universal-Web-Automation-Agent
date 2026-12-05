"""SQLite audit store. Only controlled event codes; no raw page/model data."""
from contextlib import closing
import sqlite3
from datetime import datetime, timezone
from .domain import State, TERMINAL, valid_transition


class Store:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS runs(
                run_id TEXT PRIMARY KEY, state TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS events(
                run_id TEXT NOT NULL REFERENCES runs(run_id),
                seq INTEGER NOT NULL, state TEXT NOT NULL, at TEXT NOT NULL,
                schema_version INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY(run_id, seq));
            CREATE TABLE IF NOT EXISTS approvals(
                nonce TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(run_id),
                digest TEXT NOT NULL, expires_at REAL NOT NULL, consumed_at REAL);
            CREATE TABLE IF NOT EXISTS action_receipts(
                run_id TEXT NOT NULL REFERENCES runs(run_id), action_id TEXT NOT NULL,
                proposal_digest TEXT NOT NULL, kind TEXT NOT NULL,
                started_at TEXT NOT NULL, completed_at TEXT,
                PRIMARY KEY(run_id, action_id));
            CREATE TABLE IF NOT EXISTS policy_decisions(
                run_id TEXT NOT NULL REFERENCES runs(run_id), seq INTEGER NOT NULL,
                action_id TEXT NOT NULL, proposal_digest TEXT NOT NULL,
                outcome TEXT NOT NULL, at TEXT NOT NULL,
                PRIMARY KEY(run_id, seq));
            CREATE TABLE IF NOT EXISTS proposals(
                run_id TEXT NOT NULL REFERENCES runs(run_id), action_id TEXT NOT NULL,
                proposal_digest TEXT NOT NULL, kind TEXT NOT NULL, at TEXT NOT NULL,
                PRIMARY KEY(run_id, action_id));
            CREATE TABLE IF NOT EXISTS verifications(
                run_id TEXT NOT NULL REFERENCES runs(run_id), action_id TEXT NOT NULL,
                proposal_digest TEXT NOT NULL, outcome TEXT NOT NULL, at TEXT NOT NULL,
                PRIMARY KEY(run_id, action_id));
        """)
        # The initial fixture schema used this same event format without a version field.
        if "schema_version" not in {row[1] for row in self.db.execute("PRAGMA table_info(events)")}:
            self.db.execute("ALTER TABLE events ADD COLUMN schema_version INTEGER NOT NULL DEFAULT 1")
            self.db.commit()

    def close(self):
        self.db.close()

    def _event(self, run_id: str, state: State):
        self.db.execute("""
            INSERT INTO events(run_id, seq, state, at)
            SELECT ?, COALESCE(MAX(seq), 0) + 1, ?, ?
            FROM events WHERE run_id = ?
        """, (run_id, state.value, datetime.now(timezone.utc).isoformat(), run_id))

    def create(self, run_id: str):
        with self.db:
            self.db.execute("INSERT INTO runs VALUES (?, ?)", (run_id, State.CREATED.value))
            self._event(run_id, State.CREATED)

    def state(self, run_id: str) -> State:
        row = self.db.execute("SELECT state FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if row is None:
            raise KeyError(run_id)
        return State(row[0])

    def transition(self, run_id: str, new: State):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            old = self.state(run_id)
            if new == State.SUCCEEDED:
                raise ValueError("success requires a recorded verification")
            if not valid_transition(old, new):
                raise ValueError("invalid transition")
            self.db.execute("UPDATE runs SET state=? WHERE run_id=?", (new.value, run_id))
            self._event(run_id, new)

    def events(self, run_id: str) -> list[str]:
        return [row[0] for row in self.db.execute(
            "SELECT state FROM events WHERE run_id=? ORDER BY seq", (run_id,))]

    def event_records(self, run_id: str) -> list[dict]:
        return [dict(run_id=run_id, seq=seq, state=state, at=at, schema_version=version)
                for seq, state, at, version in self.db.execute(
                    "SELECT seq, state, at, schema_version FROM events WHERE run_id=? ORDER BY seq",
                    (run_id,))]

    def delete_run(self, run_id: str):
        """Delete one terminal run and its fixture evidence in a transaction."""
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self.state(run_id) not in TERMINAL:
                raise ValueError("cannot delete a nonterminal run")
            for table in ("verifications", "action_receipts", "policy_decisions",
                          "proposals", "approvals", "events"):
                self.db.execute(f"DELETE FROM {table} WHERE run_id=?", (run_id,))
            self.db.execute("DELETE FROM runs WHERE run_id=?", (run_id,))

    def actions(self, run_id: str) -> list[dict]:
        rows = self.db.execute("""
            SELECT action_id, kind, started_at, completed_at FROM action_receipts
            WHERE run_id=? ORDER BY started_at, action_id
        """, (run_id,))
        return [dict(action_id=action_id, kind=kind, started_at=started_at,
                     returned_at=completed_at,
                     status="returned" if completed_at else "outcome_unknown")
                for action_id, kind, started_at, completed_at in rows]

    def record_decision(self, proposal, decision):
        from .policy import Decision
        if not isinstance(decision, Decision):
            raise ValueError("invalid policy decision")
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self.state(proposal.run_id) != State.POLICY_CHECK:
                raise ValueError("run is not in policy check")
            recorded = self.db.execute("""
                SELECT proposal_digest, kind FROM proposals WHERE run_id=? AND action_id=?
            """, (proposal.run_id, proposal.action_id)).fetchone()
            if recorded != (proposal.digest(), proposal.kind.value):
                raise ValueError("policy decision does not match recorded proposal")
            self.db.execute("""
                INSERT INTO policy_decisions(run_id, seq, action_id, proposal_digest, outcome, at)
                SELECT ?, COALESCE(MAX(seq), 0) + 1, ?, ?, ?, ?
                FROM policy_decisions WHERE run_id=?
            """, (proposal.run_id, proposal.action_id, proposal.digest(), decision.value,
                  datetime.now(timezone.utc).isoformat(), proposal.run_id))

    def decisions(self, run_id: str) -> list[dict]:
        return [dict(action_id=action_id, outcome=outcome, at=at)
                for action_id, outcome, at in self.db.execute(
                    "SELECT action_id, outcome, at FROM policy_decisions WHERE run_id=? ORDER BY seq",
                    (run_id,))]

    def record_proposal(self, proposal):
        """Save a redacted proposal and enter policy evaluation atomically."""
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self.state(proposal.run_id) != State.PLANNING:
                raise ValueError("run is not planning")
            self.db.execute("INSERT INTO proposals VALUES (?, ?, ?, ?, ?)", (
                proposal.run_id, proposal.action_id, proposal.digest(), proposal.kind.value,
                datetime.now(timezone.utc).isoformat()))
            self.db.execute("UPDATE runs SET state=? WHERE run_id=?",
                            (State.POLICY_CHECK.value, proposal.run_id))
            self._event(proposal.run_id, State.POLICY_CHECK)

    def proposals(self, run_id: str) -> list[dict]:
        return [dict(action_id=action_id, kind=kind, at=at)
                for action_id, kind, at in self.db.execute(
                    "SELECT action_id, kind, at FROM proposals WHERE run_id=? ORDER BY at, action_id",
                    (run_id,))]

    def issue_approval(self, run_id, approval):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self.state(run_id) != State.WAITING_APPROVAL:
                raise ValueError("run is not waiting for approval")
            self.db.execute("INSERT INTO approvals VALUES (?, ?, ?, ?, NULL)",
                            (approval.nonce, run_id, approval.digest, approval.expires_at))

    def consume_approval(self, run_id, approval, now):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self.state(run_id) != State.POLICY_CHECK:
                return False
            cursor = self.db.execute("""
                UPDATE approvals SET consumed_at=?
                WHERE nonce=? AND run_id=? AND digest=? AND expires_at=?
                  AND consumed_at IS NULL AND expires_at>?
            """, (now, approval.nonce, run_id, approval.digest, approval.expires_at, now))
            return cursor.rowcount == 1

    def start_action(self, proposal):
        """Atomically persist the action intent and its EXECUTING transition."""
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self.state(proposal.run_id) != State.POLICY_CHECK:
                raise ValueError("run is not ready to execute")
            latest = self.db.execute("""
                SELECT action_id, proposal_digest, outcome FROM policy_decisions
                WHERE run_id=? ORDER BY seq DESC LIMIT 1
            """, (proposal.run_id,)).fetchone()
            if latest != (proposal.action_id, proposal.digest(), "allow"):
                raise ValueError("no matching allow decision")
            self.db.execute("INSERT INTO action_receipts VALUES (?, ?, ?, ?, ?, NULL)", (
                proposal.run_id, proposal.action_id, proposal.digest(), proposal.kind.value,
                datetime.now(timezone.utc).isoformat()))
            self.db.execute("UPDATE runs SET state=? WHERE run_id=?",
                            (State.EXECUTING.value, proposal.run_id))
            self._event(proposal.run_id, State.EXECUTING)

    def complete_action(self, proposal):
        """Record a returned action and transition to verification atomically."""
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self.state(proposal.run_id) != State.EXECUTING:
                raise ValueError("run is not executing")
            cursor = self.db.execute("""
                UPDATE action_receipts SET completed_at=? WHERE run_id=? AND action_id=?
                  AND proposal_digest=? AND completed_at IS NULL
            """, (datetime.now(timezone.utc).isoformat(), proposal.run_id,
                  proposal.action_id, proposal.digest()))
            if cursor.rowcount != 1:
                raise ValueError("action intent missing or already completed")
            self.db.execute("UPDATE runs SET state=? WHERE run_id=?",
                            (State.VERIFYING.value, proposal.run_id))
            self._event(proposal.run_id, State.VERIFYING)

    def record_verification(self, proposal, verified):
        """Record the fixture verifier result and terminal state together."""
        if type(verified) is not bool:
            raise ValueError("invalid verification result")
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self.state(proposal.run_id) != State.VERIFYING:
                raise ValueError("run is not verifying")
            receipt = self.db.execute("""
                SELECT proposal_digest, completed_at FROM action_receipts
                WHERE run_id=? AND action_id=?
            """, (proposal.run_id, proposal.action_id)).fetchone()
            if receipt is None or receipt[0] != proposal.digest() or receipt[1] is None:
                raise ValueError("matching returned action missing")
            state = State.SUCCEEDED if verified else State.NEEDS_RECONCILIATION
            self.db.execute("INSERT INTO verifications VALUES (?, ?, ?, ?, ?)", (
                proposal.run_id, proposal.action_id, proposal.digest(),
                "passed" if verified else "failed", datetime.now(timezone.utc).isoformat()))
            self.db.execute("UPDATE runs SET state=? WHERE run_id=?", (state.value, proposal.run_id))
            self._event(proposal.run_id, state)

    def verifications(self, run_id: str) -> list[dict]:
        return [dict(action_id=action_id, outcome=outcome, at=at)
                for action_id, outcome, at in self.db.execute(
                    "SELECT action_id, outcome, at FROM verifications WHERE run_id=? ORDER BY at, action_id",
                    (run_id,))]

    def recover_run(self, run_id: str) -> State:
        """Stop one abandoned run without replay; caller must ensure no runner is active."""
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            state = self.state(run_id)
            if state in TERMINAL:
                return state
            target = (State.NEEDS_RECONCILIATION if state in {State.EXECUTING, State.VERIFYING}
                      else State.CANCELLED)
            self.db.execute("UPDATE runs SET state=? WHERE run_id=?", (target.value, run_id))
            self._event(run_id, target)
            return target

    def recover_incomplete(self):
        # Single-runner startup only. Never re-execute an incomplete action.
        for (run_id,) in self.db.execute("SELECT run_id FROM runs").fetchall():
            self.recover_run(run_id)
