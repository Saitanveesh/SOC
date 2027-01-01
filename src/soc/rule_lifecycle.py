"""Detection rule lifecycle: draft to deployed, with gates.

States and the only allowed moves::

    draft -> validated -> approved -> deployed
    retired is reachable from any state except retired itself
    rollback restores the previous version snapshot (see below)

Gates, stated plainly:

- A draft rule is stored in the ``DetectionEngine`` disabled, so
  it cannot fire in live evaluation before deployment. Editing a
  draft keeps it disabled. Deployment preparation enables it.
  (Validation measures a rule dict supplied by the caller, so a
  draft can be validated from its enabled copy without ever
  enabling it in the engine.)
- ``validated`` needs an attached labelled validation run whose
  per-rule entry for this rule has tp > 0, fp = 0 and fn = 0.
  Note the built-in labelled dataset only expects built-in rule
  IDs, so a new rule ID measured against it scores its correct
  firings as false positives; validate a new rule against a
  dataset that labels its expected cases with its own ID
  (``validate_rules(rules, dataset=...)``). If
  the entry records a rule version, it must match the current
  engine version; a stale validation does not carry over an edit.
  Editing a validated rule returns it to draft and clears the
  attached validation, because the validation no longer describes
  the edited rule.
- ``approved`` needs an approver who is neither the author nor
  the most recent editor (the same no-self-approval pattern as
  ``soc.adaptive``). Role checks belong to the API layer; the
  approver is always recorded.
- ``deployed`` is reached only from ``approved`` through
  ``prepare_deployment``, which returns an offline import bundle
  {rule, version, sha256, prepared_at, target} and enables the
  rule in this engine. Actual deployment to a lab is a human
  importing that bundle there; this code deploys nothing to any
  machine and executes no command.
- ``rollback`` restores the previous version snapshot into the
  engine through ``update_rule``. The engine version therefore
  increments again (versions never go backwards); the history
  entry records the mapping from the restored snapshot version to
  the new engine version, and a snapshot of the restored content
  is stored under the new version. A deployed rule stays deployed
  (and enabled) after rollback; any other state returns to draft
  (and disabled), because validation and approval described the
  pre-rollback content.
- ``retire`` disables the rule in the engine. The rule and its
  history stay stored for audit; nothing is deleted.

Every transition appends an audit-shaped history entry
``{at, actor, action, detail}``. Built-in rules already present
in the engine can be seeded as deployed with author ``builtin``;
seeding never creates a rule that is not already in the engine
and never overwrites an existing lifecycle record.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .detection import BUILTIN_RULES, DetectionEngine

STATES = ("draft", "validated", "approved", "deployed", "retired")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS rule_lifecycle (
    rule_id TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    author TEXT NOT NULL,
    validation_run_id TEXT,
    approved_by TEXT,
    deployed_version INTEGER,
    history_json TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rule_versions (
    rule_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    rule_json TEXT NOT NULL,
    state TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (rule_id, version)
);
"""

_BOOKKEEPING = ("version", "created_at", "updated_at")


def _now_text() -> str:
    return datetime.now(timezone.utc).isoformat()


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be non-empty text")
    return value.strip()


def _canonical_rule(rule: dict) -> dict:
    """Rule content for hashing: no created/updated timestamps.

    The version is kept, so two versions of one rule never share a
    bundle hash even when their conditions are identical.
    """
    return {
        key: deepcopy(value)
        for key, value in rule.items()
        if key not in ("created_at", "updated_at")
    }


def rule_sha256(rule: dict) -> str:
    """SHA-256 of the canonical rule JSON (see ``_canonical_rule``)."""
    canonical = json.dumps(
        _canonical_rule(rule), sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


class RuleLifecycle:
    """Lifecycle records over a ``DetectionEngine``'s rule store.

    ``db_path`` is normally the same SQLite file as the engine (and
    the event store). One connection, ``check_same_thread=False``,
    every operation under a re-entrant lock, WAL journal, matching
    the other SOC stores. The lifecycle lock is held across engine
    calls so a transition and its engine change cannot interleave
    with another lifecycle operation.
    """

    def __init__(
        self, db_path: str | Path, detection_engine: DetectionEngine
    ) -> None:
        if detection_engine is None:
            raise ValueError("detection_engine is required")
        self.db_path = Path(db_path)
        self.engine = detection_engine
        if str(self.db_path) != ":memory:" \
                and self.db_path.parent != Path(""):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout = 5000")
        self._db.execute("PRAGMA journal_mode = WAL")
        self._db.execute("PRAGMA synchronous = NORMAL")
        with self._lock:
            self._db.executescript(_SCHEMA)
            self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> "RuleLifecycle":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- internal helpers -------------------------------------------

    @staticmethod
    def _history_entry(actor: str, action: str, detail: str) -> dict:
        return {
            "at": _now_text(),
            "actor": actor,
            "action": action,
            "detail": detail,
        }

    def _row(self, rule_id: str) -> sqlite3.Row:
        row = self._db.execute(
            "SELECT * FROM rule_lifecycle WHERE rule_id = ?",
            (rule_id,),
        ).fetchone()
        if row is None:
            raise ValueError(
                f"rule {rule_id!r} has no lifecycle record; register "
                "it or seed built-in lifecycle first"
            )
        return row

    def _snapshot(
        self, rule: dict, state: str, created_by: str
    ) -> None:
        self._db.execute(
            "INSERT INTO rule_versions (rule_id, version, rule_json, "
            "state, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(rule_id, version) DO UPDATE SET "
            "rule_json = excluded.rule_json, state = excluded.state, "
            "created_by = excluded.created_by, "
            "created_at = excluded.created_at",
            (
                rule["rule_id"],
                int(rule["version"]),
                json.dumps(_canonical_rule(rule), sort_keys=True),
                state,
                created_by,
                _now_text(),
            ),
        )

    def _save(
        self,
        row: sqlite3.Row,
        *,
        state: str,
        actor: str,
        action: str,
        detail: str,
        validation_run_id: Any = ...,
        approved_by: Any = ...,
        deployed_version: Any = ...,
    ) -> None:
        history = json.loads(row["history_json"] or "[]")
        history.append(self._history_entry(actor, action, detail))
        self._db.execute(
            "UPDATE rule_lifecycle SET state = ?, "
            "validation_run_id = ?, approved_by = ?, "
            "deployed_version = ?, history_json = ?, updated_at = ? "
            "WHERE rule_id = ?",
            (
                state,
                row["validation_run_id"]
                if validation_run_id is ...
                else validation_run_id,
                row["approved_by"] if approved_by is ... else approved_by,
                row["deployed_version"]
                if deployed_version is ...
                else deployed_version,
                json.dumps(history, sort_keys=True),
                _now_text(),
                row["rule_id"],
            ),
        )

    def _require_state(
        self, row: sqlite3.Row, allowed: tuple[str, ...], action: str
    ) -> None:
        if row["state"] not in allowed:
            raise ValueError(
                f"rule {row['rule_id']!r} is {row['state']}; it "
                f"cannot be {action} from that state (allowed from: "
                + ", ".join(allowed)
                + ")"
            )

    def _record(self, row: sqlite3.Row) -> dict:
        rule = self.engine.get_rule(row["rule_id"])
        versions = [
            {
                "version": version_row["version"],
                "state": version_row["state"],
                "created_by": version_row["created_by"],
                "created_at": version_row["created_at"],
            }
            for version_row in self._db.execute(
                "SELECT version, state, created_by, created_at "
                "FROM rule_versions WHERE rule_id = ? "
                "ORDER BY version",
                (row["rule_id"],),
            ).fetchall()
        ]
        return {
            "rule_id": row["rule_id"],
            "state": row["state"],
            "author": row["author"],
            "validation_run_id": row["validation_run_id"],
            "approved_by": row["approved_by"],
            "deployed_version": row["deployed_version"],
            "version": rule["version"] if rule else None,
            "enabled": rule["enabled"] if rule else None,
            "rule": rule,
            "versions": versions,
            "history": json.loads(row["history_json"] or "[]"),
            "updated_at": row["updated_at"],
        }

    # -- creation -----------------------------------------------------

    def seed_builtin_lifecycle(self) -> dict:
        """Record built-in rules present in the engine as deployed.

        Reads ``BUILTIN_RULES`` dynamically; rules not present in
        the engine are skipped (seeding lifecycle never creates a
        rule), and rules that already have a lifecycle record are
        skipped unchanged. Safe to run again.
        """
        seeded, skipped = [], []
        with self._lock:
            for builtin in BUILTIN_RULES:
                rule_id = builtin["rule_id"]
                existing = self._db.execute(
                    "SELECT rule_id FROM rule_lifecycle "
                    "WHERE rule_id = ?",
                    (rule_id,),
                ).fetchone()
                rule = self.engine.get_rule(rule_id)
                if existing is not None or rule is None:
                    skipped.append(rule_id)
                    continue
                history = [
                    self._history_entry(
                        "builtin",
                        "seeded",
                        "built-in rule already present in the engine; "
                        f"recorded as deployed at version "
                        f"{rule['version']}"
                        + ("" if rule["enabled"]
                           else " (currently disabled in the engine)"),
                    )
                ]
                with self._db:
                    self._db.execute(
                        "INSERT INTO rule_lifecycle (rule_id, state, "
                        "author, validation_run_id, approved_by, "
                        "deployed_version, history_json, updated_at) "
                        "VALUES (?, 'deployed', 'builtin', NULL, NULL, "
                        "?, ?, ?)",
                        (
                            rule_id,
                            int(rule["version"]),
                            json.dumps(history, sort_keys=True),
                            _now_text(),
                        ),
                    )
                    self._snapshot(rule, "deployed", "builtin")
                seeded.append(rule_id)
        return {"seeded": seeded, "skipped": skipped}

    def register_rule(self, rule: dict, author: str) -> dict:
        """Create a rule in the engine as a disabled draft.

        The rule is forced disabled in the engine whatever the
        supplied ``enabled`` says: a draft must not fire in live
        evaluation. Deployment preparation enables it.
        """
        author = _text(author, "author")
        if not isinstance(rule, dict) or not rule.get("rule_id"):
            raise ValueError("rule must be an object with a rule_id")
        rule_id = rule["rule_id"]
        with self._lock:
            existing = self._db.execute(
                "SELECT rule_id FROM rule_lifecycle WHERE rule_id = ?",
                (rule_id,),
            ).fetchone()
            if existing is not None:
                raise ValueError(
                    f"rule {rule_id!r} already has a lifecycle record"
                )
            if self.engine.get_rule(rule_id) is not None:
                raise ValueError(
                    f"rule {rule_id!r} already exists in the engine "
                    "without a lifecycle record; seed built-in "
                    "lifecycle for built-in rules instead of "
                    "registering it again"
                )
            draft = {
                key: deepcopy(value)
                for key, value in rule.items()
                if key not in _BOOKKEEPING
            }
            draft["enabled"] = False
            created = self.engine.create_rule(draft)
            history = [
                self._history_entry(
                    author,
                    "registered",
                    "rule registered as draft and stored disabled; "
                    "it cannot fire until deployment preparation "
                    "enables it",
                )
            ]
            with self._db:
                self._db.execute(
                    "INSERT INTO rule_lifecycle (rule_id, state, "
                    "author, validation_run_id, approved_by, "
                    "deployed_version, history_json, updated_at) "
                    "VALUES (?, 'draft', ?, NULL, NULL, NULL, ?, ?)",
                    (
                        rule_id,
                        author,
                        json.dumps(history, sort_keys=True),
                        _now_text(),
                    ),
                )
                self._snapshot(created, "draft", author)
            return self._record(self._row(rule_id))

    # -- draft editing and validation --------------------------------

    def update_draft(
        self, rule_id: str, changes: dict, author: str
    ) -> dict:
        """Edit a draft or validated rule; it stays/goes back to draft.

        Editing a validated rule returns it to draft and clears the
        attached validation and any approval, because that evidence
        described the pre-edit rule. Approved, deployed and retired
        rules cannot be edited here. The rule stays disabled in the
        engine while it is a draft.
        """
        author = _text(author, "author")
        if not isinstance(changes, dict) or not changes:
            raise ValueError("changes must be a non-empty object")
        with self._lock:
            row = self._row(rule_id)
            self._require_state(
                row, ("draft", "validated"), "edited as a draft"
            )
            merged_changes = dict(changes)
            merged_changes["enabled"] = False
            updated = self.engine.update_rule(rule_id, merged_changes)
            was = row["state"]
            with self._db:
                self._snapshot(updated, "draft", author)
                self._save(
                    row,
                    state="draft",
                    actor=author,
                    action="edited",
                    detail=(
                        f"draft edited by {author}; now version "
                        f"{updated['version']}, stored disabled"
                        + (
                            "; editing a validated rule returned it "
                            "to draft and cleared its validation"
                            if was == "validated"
                            else ""
                        )
                    ),
                    validation_run_id=None,
                    approved_by=None,
                )
            return self._record(self._row(rule_id))

    def attach_validation(
        self,
        rule_id: str,
        validation_run: dict,
        run_id: Any = None,
        *,
        actor: str | None = None,
    ) -> dict:
        """Attach a labelled validation run; draft becomes validated.

        Gate: the run's per-rule entry for this rule must show
        tp > 0, fp = 0 and fn = 0 on the labelled synthetic
        dataset. Anything else raises a plain error stating the
        metrics, and the rule stays draft. If the entry records a
        rule version it must match the current engine version.
        ``run_id`` (or an ``id`` inside the run dict, as returned by
        ``ValidationStore``) is recorded when available.
        """
        if not isinstance(validation_run, dict):
            raise ValueError("validation_run must be a validation object")
        per_rule = validation_run.get("per_rule")
        if not isinstance(per_rule, dict) and isinstance(
            validation_run.get("run"), dict
        ):
            per_rule = validation_run["run"].get("per_rule")
        if not isinstance(per_rule, dict):
            raise ValueError(
                "validation_run has no per_rule results to attach"
            )
        entry = per_rule.get(rule_id)
        if not isinstance(entry, dict):
            raise ValueError(
                f"validation run has no result for rule {rule_id!r}; "
                "validate this rule before attaching the run"
            )
        for key in ("tp", "fp", "fn"):
            if not isinstance(entry.get(key), int) or isinstance(
                entry.get(key), bool
            ):
                raise ValueError(
                    f"validation result for rule {rule_id!r} has no "
                    f"whole-number {key} metric"
                )
        with self._lock:
            row = self._row(rule_id)
            self._require_state(
                row, ("draft", "validated"), "validated"
            )
            rule = self.engine.get_rule(rule_id)
            if rule is None:
                raise ValueError(
                    f"rule {rule_id!r} is missing from the engine"
                )
            entry_version = entry.get("version")
            if isinstance(entry_version, int) and not isinstance(
                entry_version, bool
            ) and entry_version != rule["version"]:
                raise ValueError(
                    f"validation was measured on version "
                    f"{entry_version} but the rule is now version "
                    f"{rule['version']}; re-validate the current "
                    "version before attaching"
                )
            tp, fp, fn = entry["tp"], entry["fp"], entry["fn"]
            if not (tp > 0 and fp == 0 and fn == 0):
                raise ValueError(
                    f"rule {rule_id!r} does not pass the validation "
                    f"gate: tp={tp}, fp={fp}, fn={fn}; validated "
                    "needs tp > 0, fp = 0 and fn = 0 on the "
                    "labelled synthetic dataset"
                )
            recorded_run_id = run_id
            if recorded_run_id is None:
                recorded_run_id = validation_run.get("id")
            with self._db:
                self._save(
                    row,
                    state="validated",
                    actor=_text(actor, "actor") if actor else row["author"],
                    action="validated",
                    detail=(
                        "labelled synthetic validation attached: "
                        f"tp={tp}, fp={fp}, fn={fn} for version "
                        f"{rule['version']}"
                        + (
                            f" (validation run {recorded_run_id})"
                            if recorded_run_id is not None
                            else ""
                        )
                        + "; synthetic evidence, not live proof"
                    ),
                    validation_run_id=(
                        str(recorded_run_id)
                        if recorded_run_id is not None
                        else None
                    ),
                )
            return self._record(self._row(rule_id))

    # -- approval and deployment --------------------------------------

    def approve(self, rule_id: str, approver: str) -> dict:
        """Approve a validated rule; approver must not be the author.

        The approver must also differ from the most recent editor,
        so editing someone else's draft does not create a
        self-approval path.
        """
        approver = _text(approver, "approver")
        with self._lock:
            row = self._row(rule_id)
            self._require_state(row, ("validated",), "approved")
            history = json.loads(row["history_json"] or "[]")
            last_editor = None
            for entry in reversed(history):
                if entry.get("action") in ("registered", "edited"):
                    last_editor = entry.get("actor")
                    break
            if approver.lower() == row["author"].lower():
                raise ValueError(
                    "the approver must be a different person from "
                    "the author; self-approval is not allowed"
                )
            if last_editor and approver.lower() == last_editor.lower():
                raise ValueError(
                    "the approver must be a different person from "
                    "the most recent editor; self-approval is not "
                    "allowed"
                )
            with self._db:
                self._save(
                    row,
                    state="approved",
                    actor=approver,
                    action="approved",
                    detail=f"approved by {approver}",
                    approved_by=approver,
                )
            return self._record(self._row(rule_id))

    def _bundle(self, row: sqlite3.Row, rule: dict) -> dict:
        return {
            "rule_id": row["rule_id"],
            "rule": _canonical_rule(rule),
            "version": int(rule["version"]),
            "sha256": rule_sha256(rule),
            "prepared_at": _now_text(),
            "target": "offline rule import",
            "state": row["state"],
            "author": row["author"],
            "approved_by": row["approved_by"],
            "note": (
                "deployment preparation only: actual lab deployment "
                "is a human importing this bundle there; nothing "
                "was sent to any machine"
            ),
        }

    def prepare_deployment(
        self, rule_id: str, actor: str | None = None
    ) -> dict:
        """Deploy an approved rule: enable it and return the bundle.

        Enabling goes through ``update_rule``, so the deployed
        version is one higher than the approved version; the only
        content change is ``enabled`` becoming true. The bundle
        hash covers the canonical deployed rule JSON including its
        version.
        """
        with self._lock:
            row = self._row(rule_id)
            self._require_state(row, ("approved",), "deployed")
            rule = self.engine.get_rule(rule_id)
            if rule is None:
                raise ValueError(
                    f"rule {rule_id!r} is missing from the engine"
                )
            deployed = self.engine.update_rule(
                rule_id, {"enabled": True}
            )
            with self._db:
                deployer = (
                    _text(actor, "actor") if actor
                    else row["approved_by"] or row["author"]
                )
                self._snapshot(deployed, "deployed", deployer)
                self._save(
                    row,
                    state="deployed",
                    actor=deployer,
                    action="deployed",
                    detail=(
                        "deployment prepared: rule enabled in this "
                        f"engine at version {deployed['version']}; "
                        "lab deployment is offline import of the "
                        "bundle by a human"
                    ),
                    deployed_version=int(deployed["version"]),
                )
            return self._bundle(self._row(rule_id), deployed)

    def export_bundle(self, rule_id: str) -> dict:
        """Return the deployment bundle for a deployed rule."""
        with self._lock:
            row = self._row(rule_id)
            self._require_state(row, ("deployed",), "exported")
            rule = self.engine.get_rule(rule_id)
            if rule is None:
                raise ValueError(
                    f"rule {rule_id!r} is missing from the engine"
                )
            return self._bundle(row, rule)

    # -- rollback and retire -------------------------------------------

    def rollback(self, rule_id: str, actor: str) -> dict:
        """Restore the previous version snapshot into the engine.

        The restored content is written through ``update_rule``, so
        the engine version increments again; history records which
        snapshot version was restored as which new engine version.
        Deployed rules stay deployed and enabled; every other state
        returns to draft and disabled, with validation and approval
        cleared.
        """
        actor = _text(actor, "actor")
        with self._lock:
            row = self._row(rule_id)
            if row["state"] == "retired":
                raise ValueError(
                    f"rule {rule_id!r} is retired; a retired rule "
                    "cannot be rolled back (register a new rule "
                    "instead)"
                )
            rule = self.engine.get_rule(rule_id)
            if rule is None:
                raise ValueError(
                    f"rule {rule_id!r} is missing from the engine"
                )
            previous = self._db.execute(
                "SELECT * FROM rule_versions WHERE rule_id = ? "
                "AND version < ? ORDER BY version DESC LIMIT 1",
                (rule_id, int(rule["version"])),
            ).fetchone()
            if previous is None:
                raise ValueError(
                    f"rule {rule_id!r} has no earlier version "
                    "snapshot to roll back to"
                )
            restored_content = json.loads(previous["rule_json"])
            changes = {
                key: deepcopy(value)
                for key, value in restored_content.items()
                if key not in _BOOKKEEPING
            }
            was_deployed = row["state"] == "deployed"
            changes["enabled"] = True if was_deployed else False
            restored = self.engine.update_rule(rule_id, changes)
            new_state = "deployed" if was_deployed else "draft"
            with self._db:
                self._snapshot(restored, new_state, actor)
                self._save(
                    row,
                    state=new_state,
                    actor=actor,
                    action="rolled_back",
                    detail=(
                        f"rolled back by {actor}: snapshot version "
                        f"{previous['version']} restored as engine "
                        f"version {restored['version']} (versions "
                        "never go backwards)"
                        + (
                            "; rule stays deployed and enabled"
                            if was_deployed
                            else "; rule returned to draft and "
                            "disabled, validation and approval cleared"
                        )
                    ),
                    validation_run_id=(
                        row["validation_run_id"] if was_deployed else None
                    ),
                    approved_by=(
                        row["approved_by"] if was_deployed else None
                    ),
                    deployed_version=(
                        int(restored["version"])
                        if was_deployed
                        else row["deployed_version"]
                    ),
                )
            return self._record(self._row(rule_id))

    def retire(self, rule_id: str, actor: str) -> dict:
        """Retire a rule from any state and disable it in the engine."""
        actor = _text(actor, "actor")
        with self._lock:
            row = self._row(rule_id)
            if row["state"] == "retired":
                raise ValueError(f"rule {rule_id!r} is already retired")
            rule = self.engine.get_rule(rule_id)
            detail = f"retired by {actor}"
            with self._db:
                if rule is not None and rule["enabled"]:
                    disabled = self.engine.update_rule(
                        rule_id, {"enabled": False}
                    )
                    self._snapshot(disabled, "retired", actor)
                    detail += (
                        f"; disabled in the engine at version "
                        f"{disabled['version']}"
                    )
                elif rule is not None:
                    detail += "; already disabled in the engine"
                else:
                    detail += (
                        "; rule was missing from the engine, "
                        "lifecycle record retired only"
                    )
                self._save(
                    row,
                    state="retired",
                    actor=actor,
                    action="retired",
                    detail=detail,
                )
            return self._record(self._row(rule_id))

    # -- reading --------------------------------------------------------

    def get(self, rule_id: str) -> dict | None:
        """One lifecycle record with history, or None if unknown."""
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM rule_lifecycle WHERE rule_id = ?",
                (rule_id,),
            ).fetchone()
            return self._record(row) if row else None

    def list_lifecycle(self) -> list[dict]:
        """All lifecycle records, ordered by rule ID."""
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM rule_lifecycle ORDER BY rule_id"
            ).fetchall()
            return [self._record(row) for row in rows]
