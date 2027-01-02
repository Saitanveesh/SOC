"""Persistence for research-methodology records (QA defect D9).

The methodology controls (independent evidence collector, protocol
freeze, blinded evaluation, consent/approval, legitimate activity,
negative results) were library-only: nothing could be recorded
through the product. This store wires them into the application
with durable persistence:

- Protocol state (including freeze history, blinded evaluations,
  analyst/consent/approval/outcome records) is snapshotted to
  SQLite after every mutation and restored on load. Sealed blinded
  mappings live in a separate table and are never returned by any
  read path in this module; only ``ResearchProtocol.to_dict()``
  public state leaves the store.
- The evidence collector keeps its own directory beside the
  framework database (its own write-once stores), never inside
  the framework database file.
- Legitimate-activity windows and service-availability probes are
  plain retained records.

Nothing here invents state: with no records, status reports
unavailable with a reason, never zero-filled measurements.
"""

from __future__ import annotations

import copy
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .evidence_collector import EvidenceCollector
from .research_protocol import ResearchProtocol

_RECORD_KINDS = ("legitimate_activity", "availability_probe")
_TUPLE_SEP = "\x1f"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _snapshot(protocol: ResearchProtocol) -> tuple[dict, dict]:
    """Split protocol state into public snapshot + sealed material."""
    state = copy.deepcopy(vars(protocol))
    sealed = state.pop("_sealed_mappings", {})
    versions = state.get("_versions")
    if isinstance(versions, dict):
        state["_versions"] = {
            _TUPLE_SEP.join(str(part) for part in key): value
            for key, value in versions.items()
        }
    return state, sealed


def _restore(state: dict, sealed: dict) -> ResearchProtocol:
    protocol = object.__new__(ResearchProtocol)
    restored = copy.deepcopy(state)
    versions = restored.get("_versions")
    if isinstance(versions, dict):
        restored["_versions"] = {
            tuple(key.split(_TUPLE_SEP)): value
            for key, value in versions.items()
        }
    restored["_sealed_mappings"] = copy.deepcopy(sealed or {})
    vars(protocol).update(restored)
    return protocol


class MethodologyStore:
    """Durable methodology records beside the framework database."""

    def __init__(self, db_path: str | Path, *,
                 laboratory: bool = False) -> None:
        self._lock = threading.Lock()
        self.laboratory = bool(laboratory)
        if str(db_path) == ":memory:":
            self._conn = sqlite3.connect(
                ":memory:", check_same_thread=False)
            self._collector_path: str | Path = ":memory:"
        else:
            path = Path(db_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(
                str(path), check_same_thread=False)
            self._collector_path = path.parent / "evidence-collector"
        self._conn.row_factory = sqlite3.Row
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS methodology_protocols (
                    protocol_id TEXT PRIMARY KEY,
                    state_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS methodology_sealed (
                    protocol_id TEXT PRIMARY KEY,
                    sealed_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS methodology_records (
                    kind TEXT NOT NULL,
                    record_id TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    PRIMARY KEY (kind, record_id)
                );
                """)
        self._collector: EvidenceCollector | None = None

    # -- collector -----------------------------------------------------

    @property
    def collector(self) -> EvidenceCollector:
        if self._collector is None:
            self._collector = EvidenceCollector(
                self._collector_path,
                data_kind="lab" if self.laboratory else "synthetic")
        return self._collector

    def collector_status(self) -> dict:
        collector = self.collector
        count = collector.count()
        status: dict[str, Any] = {
            "status": "connected" if count else "no_records_yet",
            "data_kind": collector.data_kind,
            "records": count,
            "head_hash": collector.head_hash(),
            "chain": collector.verify_chain(),
            "overhead": collector.overhead_summary(),
            "reference_store": (
                "evaluation-only; cannot influence detection, "
                "analysis or recommendations"),
            "note": (
                "Original telemetry is preserved write-once, "
                "separately from analytical results."
                if count else
                "Independent write-once collector is connected; "
                "no collector records exist yet."),
        }
        gaps = getattr(collector, "gaps", None)
        if callable(gaps):
            try:
                status["gaps"] = gaps()
            except Exception as exc:  # never mask as healthy
                status["gaps"] = {
                    "status": "unavailable",
                    "undefined_reason": f"gap report failed: {exc}"}
        return status

    # -- protocols -------------------------------------------------------

    def _save(self, protocol: ResearchProtocol) -> None:
        state, sealed = _snapshot(protocol)
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO methodology_protocols VALUES (?, ?, ?) "
                "ON CONFLICT(protocol_id) DO UPDATE SET "
                "state_json=excluded.state_json, "
                "updated_at=excluded.updated_at",
                (protocol.protocol_id, json.dumps(state), _now()))
            self._conn.execute(
                "INSERT INTO methodology_sealed VALUES (?, ?) "
                "ON CONFLICT(protocol_id) DO UPDATE SET "
                "sealed_json=excluded.sealed_json",
                (protocol.protocol_id, json.dumps(sealed)))

    def create_protocol(self, protocol_id: Any, title: Any,
                        content: Any = None, *,
                        created_by: Any) -> dict:
        if self.get_protocol(protocol_id) is not None:
            raise ValueError(
                f"protocol {protocol_id!r} already exists")
        protocol = ResearchProtocol(
            protocol_id, title, content, created_by=created_by)
        self._save(protocol)
        return protocol.to_dict()

    def get_protocol(self, protocol_id: Any) -> ResearchProtocol | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT state_json FROM methodology_protocols "
                "WHERE protocol_id = ?", (str(protocol_id),)
            ).fetchone()
            if row is None:
                return None
            sealed_row = self._conn.execute(
                "SELECT sealed_json FROM methodology_sealed "
                "WHERE protocol_id = ?", (str(protocol_id),)
            ).fetchone()
        sealed = (json.loads(sealed_row["sealed_json"])
                  if sealed_row else {})
        return _restore(json.loads(row["state_json"]), sealed)

    def require_protocol(self, protocol_id: Any) -> ResearchProtocol:
        protocol = self.get_protocol(protocol_id)
        if protocol is None:
            raise ValueError(f"unknown protocol {protocol_id!r}")
        return protocol

    def list_protocols(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT protocol_id FROM methodology_protocols "
                "ORDER BY protocol_id").fetchall()
        return [self.require_protocol(row["protocol_id"]).to_dict()
                for row in rows]

    def mutate_protocol(self, protocol_id: Any,
                        operation: Callable[[ResearchProtocol], Any]
                        ) -> Any:
        """Load, mutate, persist; a failed mutation saves nothing."""
        protocol = self.require_protocol(protocol_id)
        result = operation(protocol)
        self._save(protocol)
        return result

    # -- legitimate activity / availability probes ----------------------

    def add_record(self, kind: str, record: dict) -> dict:
        if kind not in _RECORD_KINDS:
            raise ValueError(f"unknown methodology record kind {kind!r}")
        if not isinstance(record, dict):
            raise ValueError("record must be an object")
        record = copy.deepcopy(record)
        record_id = str(record.get("id") or "").strip()
        if not record_id:
            raise ValueError("record id is required")
        record.setdefault("recorded_at", _now())
        record.setdefault(
            "data_origin",
            "lab" if self.laboratory else "development")
        if record["data_origin"] not in (
                "development", "pilot", "final", "lab"):
            raise ValueError(
                "data_origin must be development, pilot, final or lab")
        with self._lock, self._conn:
            try:
                self._conn.execute(
                    "INSERT INTO methodology_records VALUES "
                    "(?, ?, ?, ?)",
                    (kind, record_id, json.dumps(record),
                     record["recorded_at"]))
            except sqlite3.IntegrityError:
                raise ValueError(
                    f"{kind} record {record_id!r} already exists; "
                    "records are retained, never overwritten"
                ) from None
        return copy.deepcopy(record)

    def list_records(self, kind: str) -> list[dict]:
        if kind not in _RECORD_KINDS:
            raise ValueError(f"unknown methodology record kind {kind!r}")
        with self._lock:
            rows = self._conn.execute(
                "SELECT record_json FROM methodology_records "
                "WHERE kind = ? ORDER BY recorded_at, record_id",
                (kind,)).fetchall()
        return [json.loads(row["record_json"]) for row in rows]

    # -- workspace status from real records ------------------------------

    def status(self) -> dict:
        protocols = self.list_protocols()
        legitimate = self.list_records("legitimate_activity")
        probes = self.list_records("availability_probe")
        outcomes = [record for protocol in protocols
                    for record in protocol.get("outcome_records", [])]
        evaluations = [evaluation for protocol in protocols
                       for evaluation in protocol.get("evaluations", [])]
        frozen = [p for p in protocols
                  if p.get("status") in ("frozen", "approved")]
        unavailable = lambda reason: {  # noqa: E731
            "value": None, "status": "unavailable",
            "undefined_reason": reason}
        return {
            "evidence_collector": self.collector_status(),
            "protocol": {
                "freeze_status": (
                    "frozen" if frozen else
                    "not_frozen" if protocols else "none_recorded"),
                "protocols": len(protocols),
                "frozen_protocols": [
                    {"protocol_id": p["protocol_id"],
                     "version": p["version"],
                     "status": p["status"],
                     "freeze_record": p.get("freeze_record")}
                    for p in frozen],
                "data_origins": ["development", "pilot", "final"],
                "note": (
                    "The evaluation protocol must be frozen and "
                    "approved before final results are collected. "
                    "Development and pilot data stay separate "
                    "from final data."),
            },
            "blinded_evaluation": (
                {"evaluations": len(evaluations),
                 "unblinded": sum(
                     1 for e in evaluations if e.get("unblinded")),
                 "note": "Scoring hides configuration identity "
                         "until scores lock."}
                if evaluations else unavailable(
                    "no blinded evaluation recorded yet; scoring "
                    "hides configuration identity until scores lock")),
            "human_subjects": {
                "institutional_approvals": sum(
                    len(p.get("institutional_approvals", []))
                    for p in protocols),
                "participant_consents": sum(
                    len(p.get("consents", [])) for p in protocols),
                "analysts_recorded": sum(
                    len(p.get("analysts", [])) for p in protocols),
                "note": "Approval and consent records are "
                        "required before analyst tasks can be "
                        "marked final.",
            },
            "negative_results": {
                "records": outcomes,
                "count": len(outcomes),
                "note": "Failed experiments, incorrect "
                        "conclusions, missing measurements and "
                        "negative results are recorded and "
                        "retained; exclusion needs a reason and "
                        "a sensitivity note.",
            },
            "legitimate_activity": (
                {"records": legitimate, "count": len(legitimate),
                 "note": "False alerts are measured against "
                         "legitimate-activity windows."}
                if legitimate else unavailable(
                    "no legitimate-activity windows recorded yet; "
                    "false alerts are measured against them")),
            "availability_impact": (
                {"records": probes, "count": len(probes),
                 "note": "Legitimate service availability is "
                         "probed before, during and after "
                         "defensive response."}
                if probes else unavailable(
                    "no defensive-response availability probes "
                    "recorded yet")),
        }
