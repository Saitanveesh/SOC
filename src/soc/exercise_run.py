"""End-to-end exercise run orchestration.

One run ties the four environments together with a common exercise
identifier: instructor authorization, victim preparation, approved
validation campaign, telemetry collection, monitor correlation,
alerts, twin update, blue-team investigation, recommendations,
authorized defensive actions, recovery and retest, and the final
evidence report. Each stage records who did it, when, and the
evidence references it produced, so the chain is auditable without
manual duplication between modules.

This module records and sequences work; it does not launch attacks,
execute commands on victims, or change infrastructure. In
development mode telemetry may be labelled simulated; in laboratory
mode simulated records are refused.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

STAGES = (
    "authorized",
    "victim_prepared",
    "campaign_running",
    "telemetry_collected",
    "monitor_correlated",
    "alerts_raised",
    "twin_updated",
    "blue_investigating",
    "recommendations_ready",
    "actions_recorded",
    "recovered_retested",
    "report_ready",
)

STAGE_LABELS = {
    "authorized": "Instructor authorized the exercise",
    "victim_prepared": "Victim environment prepared",
    "campaign_running": "Approved validation campaign running",
    "telemetry_collected": "Telemetry collected from the victim",
    "monitor_correlated": "Monitor correlated the events",
    "alerts_raised": "Alerts raised",
    "twin_updated": "Digital Twin updated",
    "blue_investigating": "Blue Team investigating",
    "recommendations_ready": "Defensive recommendations ready",
    "actions_recorded": "Authorized defensive actions recorded",
    "recovered_retested": "Environment recovered and retested",
    "report_ready": "Evidence report ready",
}

TERMINAL = ("report_ready", "stopped", "failed")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _text(value: Any, field: str, *, required: bool = True) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValueError(f"{field} must be text")
    value = value.strip()
    if required and not value:
        raise ValueError(f"{field} is required")
    if len(value) > 500:
        raise ValueError(f"{field} is too long")
    return value


class ExerciseRunService:
    """State machine for one coordinated Red-Victim-Monitor-Blue run."""

    def __init__(self, db_path: str | Path, mode: str = "development"):
        self.db_path = str(db_path)
        self.mode = mode
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        with self._lock, self._db:
            self._db.execute(
                """CREATE TABLE IF NOT EXISTS exercise_runs (
                    run_id TEXT PRIMARY KEY,
                    exercise_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    requested_by TEXT NOT NULL,
                    authorized_by TEXT,
                    victim_ref TEXT NOT NULL,
                    campaign_ref TEXT,
                    simulated INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )"""
            )
            self._db.execute(
                """CREATE TABLE IF NOT EXISTS exercise_run_stages (
                    run_id TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    note TEXT NOT NULL,
                    evidence_refs TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    PRIMARY KEY (run_id, stage)
                )"""
            )

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # -- creation and authorization ------------------------------------
    def create_run(self, data: dict) -> dict:
        if not isinstance(data, dict):
            raise ValueError("run details are required")
        exercise_id = _text(data.get("exercise_id"), "exercise_id")
        title = _text(data.get("title"), "title")
        requested_by = _text(data.get("requested_by"), "requested_by")
        victim_ref = _text(data.get("victim_ref"), "victim_ref")
        simulated = bool(data.get("simulated"))
        if simulated and self.mode == "laboratory":
            raise ValueError(
                "simulated runs are refused in laboratory mode; "
                "genuine telemetry is required"
            )
        run_id = "run-" + uuid.uuid4().hex[:12]
        now = _now()
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO exercise_runs VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (run_id, exercise_id, title, "draft", requested_by, None,
                 victim_ref, _text(data.get("campaign_ref"),
                                   "campaign_ref", required=False) or None,
                 1 if simulated else 0, now, now),
            )
        return self.get_run(run_id)

    def authorize(self, run_id: str, authorized_by: str,
                  note: str = "") -> dict:
        run = self._require(run_id)
        authorized_by = _text(authorized_by, "authorized_by")
        if run["stage"] != "draft":
            raise ValueError("only a draft run can be authorized")
        if authorized_by == run["requested_by"]:
            raise ValueError(
                "the instructor authorizing the run must be a "
                "different person from the requester"
            )
        with self._lock, self._db:
            self._db.execute(
                "UPDATE exercise_runs SET authorized_by=? WHERE run_id=?",
                (authorized_by, run_id),
            )
        return self._advance(run_id, "authorized", authorized_by, note, [])

    # -- stage progression ----------------------------------------------
    def advance(self, run_id: str, stage: str, actor: str,
                note: str = "", evidence_refs: list | None = None) -> dict:
        run = self._require(run_id)
        if stage not in STAGES:
            raise ValueError(f"unknown stage: {stage}")
        if stage == "authorized":
            raise ValueError("use authorize() for the first stage")
        if run["stage"] in TERMINAL:
            raise ValueError(f"run is {run['stage']} and cannot advance")
        expected = self._next_stage(run["stage"])
        if stage != expected:
            raise ValueError(
                f"stages run in order; next stage is "
                f"'{STAGE_LABELS[expected]}', not '{STAGE_LABELS[stage]}'"
            )
        return self._advance(run_id, stage, _text(actor, "actor"),
                             note, evidence_refs or [])

    def _next_stage(self, current: str) -> str:
        if current == "draft":
            return "authorized"
        return STAGES[STAGES.index(current) + 1]

    def _advance(self, run_id, stage, actor, note, evidence_refs):
        refs = []
        for ref in evidence_refs:
            refs.append(_text(ref, "evidence_ref"))
        now = _now()
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO exercise_run_stages VALUES (?,?,?,?,?,?)",
                (run_id, stage, actor, _text(note, "note", required=False),
                 json.dumps(refs), now),
            )
            self._db.execute(
                "UPDATE exercise_runs SET stage=?, updated_at=? "
                "WHERE run_id=?",
                (stage, now, run_id),
            )
        return self.get_run(run_id)

    def stop(self, run_id: str, actor: str, reason: str) -> dict:
        """Emergency stop: any non-terminal run can be stopped."""
        run = self._require(run_id)
        if run["stage"] in TERMINAL:
            raise ValueError(f"run is already {run['stage']}")
        now = _now()
        with self._lock, self._db:
            self._db.execute(
                "INSERT OR REPLACE INTO exercise_run_stages "
                "VALUES (?,?,?,?,?,?)",
                (run_id, "stopped", _text(actor, "actor"),
                 _text(reason, "reason"), "[]", now),
            )
            self._db.execute(
                "UPDATE exercise_runs SET stage='stopped', updated_at=? "
                "WHERE run_id=?",
                (now, run_id),
            )
        return self.get_run(run_id)

    # -- reading ---------------------------------------------------------
    def _require(self, run_id: str) -> dict:
        run = self.get_run(_text(run_id, "run_id"))
        if run is None:
            raise ValueError(f"unknown exercise run: {run_id}")
        return run

    def get_run(self, run_id: str) -> dict | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM exercise_runs WHERE run_id=?", (run_id,)
            ).fetchone()
            if row is None:
                return None
            stages = self._db.execute(
                "SELECT * FROM exercise_run_stages WHERE run_id=? "
                "ORDER BY recorded_at, rowid",
                (run_id,),
            ).fetchall()
        run = dict(row)
        run["simulated"] = bool(run["simulated"])
        run["stage_label"] = STAGE_LABELS.get(
            run["stage"], run["stage"].replace("_", " ").title())
        run["stages"] = [
            {
                "stage": s["stage"],
                "label": STAGE_LABELS.get(s["stage"], s["stage"]),
                "actor": s["actor"],
                "note": s["note"],
                "evidence_refs": json.loads(s["evidence_refs"]),
                "recorded_at": s["recorded_at"],
            }
            for s in stages
        ]
        run["next_stage"] = (
            None if run["stage"] in TERMINAL
            else self._next_stage(run["stage"])
        )
        run["complete"] = run["stage"] == "report_ready"
        return run

    def list_runs(self, exercise_id: str | None = None) -> list[dict]:
        with self._lock:
            if exercise_id:
                rows = self._db.execute(
                    "SELECT run_id FROM exercise_runs WHERE exercise_id=? "
                    "ORDER BY created_at",
                    (exercise_id,),
                ).fetchall()
            else:
                rows = self._db.execute(
                    "SELECT run_id FROM exercise_runs ORDER BY created_at"
                ).fetchall()
        return [self.get_run(row["run_id"]) for row in rows]

    def report(self, run_id: str) -> dict:
        """Evidence-backed run report with an integrity hash."""
        run = self._require(run_id)
        body = {
            "run_id": run["run_id"],
            "exercise_id": run["exercise_id"],
            "title": run["title"],
            "stage": run["stage"],
            "complete": run["complete"],
            "simulated": run["simulated"],
            "data_label": (
                "Simulated training run" if run["simulated"]
                else "Laboratory run"
            ),
            "requested_by": run["requested_by"],
            "authorized_by": run["authorized_by"],
            "victim_ref": run["victim_ref"],
            "campaign_ref": run["campaign_ref"],
            "stages": run["stages"],
            "evidence_refs": sorted({
                ref for stage in run["stages"]
                for ref in stage["evidence_refs"]
            }),
            "generated_at": _now(),
        }
        canonical = json.dumps(
            {k: v for k, v in body.items() if k != "generated_at"},
            sort_keys=True,
        )
        body["integrity_sha256"] = hashlib.sha256(
            canonical.encode("utf-8")).hexdigest()
        return body

    def summary(self) -> dict:
        runs = self.list_runs()
        return {
            "total": len(runs),
            "complete": sum(1 for r in runs if r["complete"]),
            "stopped": sum(1 for r in runs if r["stage"] == "stopped"),
            "in_progress": sum(
                1 for r in runs if r["stage"] not in TERMINAL),
            "stages": [
                {"stage": s, "label": STAGE_LABELS[s]} for s in STAGES
            ],
        }
