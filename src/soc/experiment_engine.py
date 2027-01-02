"""Repeatable, versioned experiment records for the SOC range.

An experiment record pins everything needed to repeat a run and to
judge its result later: objective, hypothesis, framework design
(single / A-B / ablation), hardware, OS, tool and rule versions,
initial infrastructure state, the approved scenario, independent
and dependent variables, clock synchronisation (source and
uncertainty), expected and actual observations, evidence
references, measurements and limitations.

Records are versioned and append-only. Every update or status
change inserts a new immutable version row carrying a SHA-256
content hash and a link to its parent version (number and hash);
earlier versions are never rewritten, so ``verify()`` can detect
tampering with stored content, hashes, or the version chain.
SQLite triggers additionally refuse UPDATE/DELETE on version rows.

Provenance labelling is mandatory: ``data_origin`` is ``"lab"`` or
``"development_fixture"``, has no default, and can never change
after creation -- a fixture record cannot be relabelled as lab
data, including through cloning or templates.

Ground truth is referenced by identifier only
(``ground_truth_ref``). Its content is never stored here; passing
it in is refused, so the answer key cannot leak into the record
being scored against it.

This module records experiments; it does not run scenarios, launch
tools, or change infrastructure. Standard library only, offline.
All records are plain JSON-serializable dicts.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DATA_ORIGINS = ("lab", "development_fixture")
_DATA_LABELS = {
    "lab": "Lab data (measured in the physical lab)",
    "development_fixture": (
        "Development fixture (not lab data; never quote as a "
        "lab measurement)"
    ),
}
_ORIGIN_ALIASES = {
    "lab": "lab",
    "laboratory": "lab",
    "development_fixture": "development_fixture",
    "development-fixture": "development_fixture",
    "fixture": "development_fixture",
}

STATUSES = ("draft", "approved", "running", "completed", "aborted")
TRANSITIONS = {
    "draft": ("approved", "aborted"),
    "approved": ("running", "aborted"),
    "running": ("completed", "aborted"),
    "completed": (),
    "aborted": (),
}
TERMINAL_STATUSES = ("completed", "aborted")

FRAMEWORK_DESIGNS = ("single", "a_b", "ablation")
_DESIGN_ALIASES = {
    "single": "single",
    "a_b": "a_b",
    "a/b": "a_b",
    "ab": "a_b",
    "a-b": "a_b",
    "ablation": "ablation",
}

# Fields that define a repeatable configuration. They may only be
# changed while the record is a draft; after approval the approved
# configuration is fixed and a change means cloning to a new draft.
CONFIG_FIELDS = (
    "objective",
    "hypothesis",
    "framework_config",
    "hardware_config",
    "os_version",
    "tool_versions",
    "rule_versions",
    "initial_infrastructure_state",
    "approved_scenario",
    "independent_variables",
    "dependent_variables",
    "expected_observations",
    "clock_sync",
    "ground_truth_ref",
)
# Result fields are reset by cloning: a repeat run starts with no
# results of its own, however the source run turned out.
_RESULT_FIELDS = (
    "started_at",
    "ended_at",
    "actual_observations",
    "evidence_refs",
    "measurements",
    "abort_reason",
)
_INPUT_ALIASES = {
    "experiment_id": "id",
    "approved_scenario_ref": "approved_scenario",
    "scenario_ref": "approved_scenario",
    "ground_truth_id": "ground_truth_ref",
    "ground_truth_reference": "ground_truth_ref",
}
_KNOWN_FIELDS = frozenset(
    set(CONFIG_FIELDS)
    | set(_RESULT_FIELDS)
    | {
        "id", "title", "data_origin", "status", "limitations",
        "clock_sync_source", "clock_sync_uncertainty_ms",
    }
)
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def _sha256(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _text(value: Any, field: str, *, required: bool = True,
          limit: int = 2000) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValueError(f"{field} must be text")
    value = value.strip()
    if required and not value:
        raise ValueError(f"{field} is required")
    if len(value) > limit:
        raise ValueError(f"{field} is too long")
    return value


def _json_clean(value: Any, field: str) -> Any:
    """Return a deep copy holding only JSON values, or raise.

    Tuples become lists. Non-finite floats, non-text dict keys and
    arbitrary objects are refused: a record that cannot be written
    as JSON cannot be hashed or reproduced.
    """
    if value is None or isinstance(value, (str, bool)):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{field} must not contain non-finite numbers")
        return value
    if isinstance(value, (list, tuple)):
        return [_json_clean(item, field) for item in value]
    if isinstance(value, dict):
        clean = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError(f"{field} object keys must be text")
            clean[key] = _json_clean(item, field)
        return clean
    raise ValueError(f"{field} must be JSON-serializable")


def _object(value: Any, field: str) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"{field} must be an object")
    return _json_clean(value, field)


def _text_list(value: Any, field: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{field} must be a list of text values")
    items = []
    for item in value:
        text = _text(item, field, limit=500)
        if text not in items:
            items.append(text)
    return items


def _observation_list(value: Any, field: str) -> list:
    if value is None:
        return []
    if isinstance(value, (str, dict)):
        value = [value]
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{field} must be a list of observations")
    items = []
    for item in value:
        if isinstance(item, str):
            items.append(_text(item, field))
        elif isinstance(item, dict):
            if not item:
                raise ValueError(f"{field} entries must not be empty")
            items.append(_json_clean(item, field))
        else:
            raise ValueError(
                f"{field} entries must be text or objects")
    return items


def _variables(value: Any, field: str) -> list:
    if value is None:
        return []
    if isinstance(value, (str, dict)):
        value = [value]
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{field} must be a list of variables")
    variables, names = [], set()
    for item in value:
        if isinstance(item, str):
            name, entry = _text(item, field, limit=200), None
            entry = name
        elif isinstance(item, dict):
            name = _text(item.get("name"), f"{field} name", limit=200)
            entry = _json_clean(item, field)
        else:
            raise ValueError(
                f"{field} entries must be names or objects with a name")
        if name in names:
            raise ValueError(f"{field} lists {name!r} twice")
        names.add(name)
        variables.append(entry)
    return variables


def _version_map(value: Any, field: str) -> dict:
    """Normalise tool versions to a {name: version} object."""
    if value is None:
        return {}
    entries: dict[str, str] = {}
    if isinstance(value, dict):
        pairs = list(value.items())
    elif isinstance(value, (list, tuple)):
        pairs = []
        for item in value:
            if not isinstance(item, dict):
                raise ValueError(
                    f"{field} entries must be objects with name/version")
            pairs.append((item.get("name") or item.get("tool")
                          or item.get("id"), item.get("version")))
    else:
        raise ValueError(f"{field} must be an object or a list")
    for name, version in pairs:
        name = _text(name, f"{field} name", limit=200)
        if isinstance(version, (int, float)) and not isinstance(
                version, bool):
            version = str(version)
        version = _text(version, f"{field}[{name!r}] version",
                        limit=200)
        if name in entries:
            raise ValueError(f"{field} lists {name!r} twice")
        entries[name] = version
    return dict(sorted(entries.items()))


def _rule_versions(value: Any) -> list[dict]:
    """Normalise rule versions to sorted [{rule_id, version}].

    Matches research_metrics.experiment_config: a bare rule id is
    refused because an unversioned reference cannot reproduce a run.
    """
    if value is None:
        return []
    if isinstance(value, dict):
        value = [{"rule_id": key, "version": version}
                 for key, version in value.items()]
    if not isinstance(value, (list, tuple)):
        raise ValueError("rule_versions must be a list of "
                         "{rule_id, version} references")
    refs, seen = [], set()
    for item in value:
        if not isinstance(item, dict):
            raise ValueError(
                "rule_versions entries must be {rule_id, version}; "
                "a bare rule id is not a reproducible reference")
        rule_id = _text(item.get("rule_id") or item.get("id"),
                        "rule_versions rule_id", limit=200)
        version = item.get("version")
        if isinstance(version, (int, float)) and not isinstance(
                version, bool):
            version = str(version)
        version = _text(version, f"rule_versions[{rule_id!r}] version",
                        limit=200)
        if rule_id in seen:
            raise ValueError(f"rule {rule_id!r} is referenced twice")
        seen.add(rule_id)
        refs.append({"rule_id": rule_id, "version": version})
    return sorted(refs, key=lambda ref: ref["rule_id"])


def _framework_config(value: Any) -> dict:
    if value is None:
        return {}
    if isinstance(value, str):
        value = {"design": value}
    if not isinstance(value, dict):
        raise ValueError("framework_config must be an object")
    config = _json_clean(value, "framework_config")
    if not config:
        return {}
    raw_design = config.get("design") or config.get("type") or "single"
    if not isinstance(raw_design, str) or \
            raw_design.strip().lower() not in _DESIGN_ALIASES:
        raise ValueError(
            "framework_config design must be 'single', 'a_b' or "
            f"'ablation', got {raw_design!r}")
    config["design"] = _DESIGN_ALIASES[raw_design.strip().lower()]
    config.pop("type", None)
    variants = config.get("variants") or []
    if not isinstance(variants, list):
        raise ValueError("framework_config variants must be a list")
    names = set()
    for variant in variants:
        if isinstance(variant, str):
            name = _text(variant, "framework_config variant", limit=200)
        elif isinstance(variant, dict):
            name = _text(variant.get("name"),
                         "framework_config variant name", limit=200)
        else:
            raise ValueError(
                "framework_config variants must be names or objects "
                "with a name")
        if name in names:
            raise ValueError(
                f"framework_config lists variant {name!r} twice")
        names.add(name)
    if config["design"] in ("a_b", "ablation") and len(variants) < 2:
        raise ValueError(
            f"a {config['design']} framework_config needs at least "
            "two named variants to compare")
    if config["design"] == "ablation" and not (
            config.get("ablated_components")
            or any(isinstance(v, dict) and v.get("ablated_components")
                   for v in variants)):
        raise ValueError(
            "an ablation framework_config must name the "
            "ablated_components being removed")
    baseline = config.get("baseline_variant")
    if baseline is not None and names and baseline not in names:
        raise ValueError(
            "framework_config baseline_variant must be one of the "
            "named variants")
    return config


def _approved_scenario(value: Any) -> dict:
    if value is None:
        return {}
    if isinstance(value, str):
        return {"scenario_id": _text(value, "approved_scenario",
                                     limit=500)}
    if not isinstance(value, dict):
        raise ValueError(
            "approved_scenario must be a scenario id or an object")
    scenario = _json_clean(value, "approved_scenario")
    if not scenario:
        return {}
    scenario_id = scenario.get("scenario_id") or scenario.get("id") \
        or scenario.get("name")
    scenario["scenario_id"] = _text(
        scenario_id, "approved_scenario scenario_id", limit=500)
    return scenario


def _clock_sync(data: dict) -> dict:
    raw = data.get("clock_sync")
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("clock_sync must be an object with source "
                         "and uncertainty_ms")
    source = raw.get("source", data.get("clock_sync_source"))
    uncertainty = raw.get(
        "uncertainty_ms", data.get("clock_sync_uncertainty_ms"))
    if source is None and uncertainty is None:
        return {}
    source = _text(source, "clock_sync source", limit=500)
    if isinstance(uncertainty, bool) or not isinstance(
            uncertainty, (int, float)) \
            or not math.isfinite(uncertainty) or uncertainty < 0:
        raise ValueError(
            "clock_sync uncertainty_ms must be a finite number >= 0")
    return {"source": source, "uncertainty_ms": uncertainty}


def _timestamp(value: Any, field: str) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, str):
        try:
            moment = datetime.fromisoformat(
                value.strip().replace("Z", "+00:00"))
        except ValueError:
            raise ValueError(
                f"{field} must be an ISO 8601 timestamp") from None
    else:
        raise ValueError(f"{field} must be an ISO 8601 timestamp")
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat()


def require_data_origin(value: Any) -> str:
    """Validate the mandatory lab/fixture label; return it."""
    if isinstance(value, str) and \
            value.strip().lower() in _ORIGIN_ALIASES:
        return _ORIGIN_ALIASES[value.strip().lower()]
    raise ValueError(
        "data_origin is mandatory and must be 'lab' or "
        f"'development_fixture', got {value!r}; unlabelled "
        "experiment records are not produced")


def config_fingerprint(record: dict) -> str:
    """Hash of the repeatable configuration of a record/template.

    Identical configurations fingerprint identically regardless of
    record id, status, timestamps or results, which is what makes
    a clone verifiably a repeat of the same experiment.
    """
    subset = {field: record.get(field) for field in CONFIG_FIELDS}
    subset["data_origin"] = record.get("data_origin")
    subset["limitations"] = record.get("limitations")
    return _sha256(subset)


class ExperimentEngine:
    """SQLite-backed, append-only experiment record store.

    ``db_path`` defaults to an in-memory database; pass a file path
    (str or Path) for a persistent store. One engine owns one
    connection; ``close()`` releases it (also a context manager).
    """

    def __init__(self, db_path: str | Path = ":memory:"):
        self.db_path = str(db_path)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        with self._lock, self._db:
            self._db.executescript(
                """
                CREATE TABLE IF NOT EXISTS experiments (
                    experiment_id TEXT PRIMARY KEY,
                    data_origin TEXT NOT NULL,
                    status TEXT NOT NULL,
                    current_version INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS experiment_versions (
                    experiment_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    parent_version INTEGER,
                    parent_hash TEXT,
                    content_hash TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    content_json TEXT NOT NULL,
                    PRIMARY KEY (experiment_id, version)
                );
                CREATE TABLE IF NOT EXISTS experiment_templates (
                    template_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    data_origin TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    config_fingerprint TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    content_json TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS experiment_versions_immutable_u
                BEFORE UPDATE ON experiment_versions
                BEGIN SELECT RAISE(ABORT,
                    'experiment versions are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS experiment_versions_immutable_d
                BEFORE DELETE ON experiment_versions
                BEGIN SELECT RAISE(ABORT,
                    'experiment versions are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS experiment_templates_immutable_u
                BEFORE UPDATE ON experiment_templates
                BEGIN SELECT RAISE(ABORT,
                    'experiment templates are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS experiment_templates_immutable_d
                BEFORE DELETE ON experiment_templates
                BEGIN SELECT RAISE(ABORT,
                    'experiment templates are immutable'); END;
                """
            )

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> ExperimentEngine:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # -- input normalisation -------------------------------------------
    def _normalise_input(self, data: Any, *, creating: bool) -> dict:
        if not isinstance(data, dict):
            raise ValueError("experiment details must be an object")
        data = dict(data)
        if "ground_truth" in data or "ground_truth_content" in data:
            raise ValueError(
                "ground truth content is never stored here; pass "
                "ground_truth_ref (an identifier) only")
        for alias, field in _INPUT_ALIASES.items():
            if alias in data:
                if field in data and data[field] != data[alias]:
                    raise ValueError(
                        f"{alias} and {field} disagree")
                data[field] = data.pop(alias)
        unknown = sorted(set(data) - _KNOWN_FIELDS)
        if unknown:
            raise ValueError(
                f"unknown experiment field(s): {', '.join(unknown)}")
        out: dict[str, Any] = {}
        if "id" in data:
            record_id = _text(data["id"], "id", limit=128)
            if not _ID_RE.match(record_id):
                raise ValueError(
                    "id must start alphanumeric and contain only "
                    "letters, digits, '.', '_' or '-'")
            out["id"] = record_id
        if "title" in data:
            out["title"] = _text(data["title"], "title",
                                 required=False, limit=500)
        if "objective" in data or creating:
            out["objective"] = _text(data.get("objective"), "objective")
        if "hypothesis" in data or creating:
            out["hypothesis"] = _text(
                data.get("hypothesis"), "hypothesis")
        if "data_origin" in data or creating:
            out["data_origin"] = require_data_origin(
                data.get("data_origin"))
        if "status" in data:
            if not creating or data["status"] != "draft":
                raise ValueError(
                    "new experiments start as 'draft'; use "
                    "transition() to change status")
        if "framework_config" in data:
            out["framework_config"] = _framework_config(
                data["framework_config"])
        if "hardware_config" in data:
            out["hardware_config"] = _object(
                data["hardware_config"], "hardware_config")
        if "os_version" in data:
            out["os_version"] = _text(
                data["os_version"], "os_version", required=False,
                limit=500)
        if "tool_versions" in data:
            out["tool_versions"] = _version_map(
                data["tool_versions"], "tool_versions")
        if "rule_versions" in data:
            out["rule_versions"] = _rule_versions(data["rule_versions"])
        if "initial_infrastructure_state" in data:
            out["initial_infrastructure_state"] = _object(
                data["initial_infrastructure_state"],
                "initial_infrastructure_state")
        if "approved_scenario" in data:
            out["approved_scenario"] = _approved_scenario(
                data["approved_scenario"])
        for field in ("independent_variables", "dependent_variables"):
            if field in data:
                out[field] = _variables(data[field], field)
        for field in ("expected_observations", "actual_observations"):
            if field in data:
                out[field] = _observation_list(data[field], field)
        if "evidence_refs" in data:
            out["evidence_refs"] = _text_list(
                data["evidence_refs"], "evidence_refs")
        if "measurements" in data:
            measurements = data["measurements"]
            if isinstance(measurements, dict):
                measurements = [measurements]
            if measurements is None:
                measurements = []
            if not isinstance(measurements, (list, tuple)) or any(
                    not isinstance(m, dict) for m in measurements):
                raise ValueError(
                    "measurements must be a list of measurement objects")
            out["measurements"] = _json_clean(
                list(measurements), "measurements")
        if "limitations" in data:
            out["limitations"] = _text_list(
                data["limitations"], "limitations")
        if any(key in data for key in (
                "clock_sync", "clock_sync_source",
                "clock_sync_uncertainty_ms")):
            out["clock_sync"] = _clock_sync(data)
        if "ground_truth_ref" in data:
            ref = data["ground_truth_ref"]
            if ref is not None and not isinstance(ref, str):
                raise ValueError(
                    "ground_truth_ref must be an identifier (text); "
                    "ground truth content is never stored here")
            out["ground_truth_ref"] = (
                _text(ref, "ground_truth_ref", limit=500)
                if ref else None)
        for field in ("started_at", "ended_at"):
            if field in data:
                if creating and data[field]:
                    raise ValueError(
                        f"{field} is set by the lifecycle, not at "
                        "creation")
                out[field] = _timestamp(data[field], field)
        if "abort_reason" in data:
            out["abort_reason"] = _text(
                data["abort_reason"], "abort_reason", required=False)
        return out

    @staticmethod
    def _blank_record() -> dict:
        return {
            "title": "",
            "framework_config": {},
            "hardware_config": {},
            "os_version": "",
            "tool_versions": {},
            "rule_versions": [],
            "initial_infrastructure_state": {},
            "approved_scenario": {},
            "independent_variables": [],
            "dependent_variables": [],
            "started_at": None,
            "ended_at": None,
            "expected_observations": [],
            "actual_observations": [],
            "evidence_refs": [],
            "measurements": [],
            "limitations": [],
            "clock_sync": {},
            "ground_truth_ref": None,
            "abort_reason": "",
            "cloned_from": None,
        }

    def _finalise(self, content: dict) -> dict:
        """Derive labels/fingerprint and check cross-field rules."""
        content["experiment_id"] = content["id"]
        content["data_label"] = _DATA_LABELS[content["data_origin"]]
        content["is_lab"] = content["data_origin"] == "lab"
        clock = content.get("clock_sync") or {}
        content["clock_sync_source"] = clock.get("source")
        content["clock_sync_uncertainty_ms"] = clock.get(
            "uncertainty_ms")
        started, ended = content.get("started_at"), content.get(
            "ended_at")
        if started and ended and ended < started:
            raise ValueError("ended_at must not be before started_at")
        content["config_fingerprint"] = config_fingerprint(content)
        return content

    # -- version storage -------------------------------------------------
    def _insert_version(self, content: dict) -> dict:
        """Append ``content`` as the next version; return the record."""
        record_id = content["id"]
        with self._lock:
            row = self._db.execute(
                "SELECT current_version, created_at FROM experiments "
                "WHERE experiment_id=?", (record_id,)).fetchone()
            if row is None:
                version, parent_version, parent_hash = 1, None, None
                content["created_at"] = content["version_created_at"]
            else:
                version = row["current_version"] + 1
                parent = self._db.execute(
                    "SELECT content_hash FROM experiment_versions "
                    "WHERE experiment_id=? AND version=?",
                    (record_id, row["current_version"])).fetchone()
                parent_version = row["current_version"]
                parent_hash = parent["content_hash"] if parent else None
                content["created_at"] = row["created_at"]
            content["version"] = version
            content["parent_version"] = parent_version
            content["parent_hash"] = parent_hash
            content["updated_at"] = content["version_created_at"]
            content["content_hash"] = _sha256(
                {k: v for k, v in content.items()
                 if k != "content_hash"})
            with self._db:
                if row is None:
                    self._db.execute(
                        "INSERT INTO experiments VALUES (?,?,?,?,?,?)",
                        (record_id, content["data_origin"],
                         content["status"], version,
                         content["created_at"], content["updated_at"]))
                else:
                    self._db.execute(
                        "UPDATE experiments SET status=?, "
                        "current_version=?, updated_at=? "
                        "WHERE experiment_id=?",
                        (content["status"], version,
                         content["updated_at"], record_id))
                self._db.execute(
                    "INSERT INTO experiment_versions VALUES "
                    "(?,?,?,?,?,?,?,?)",
                    (record_id, version, parent_version, parent_hash,
                     content["content_hash"], content["status"],
                     content["version_created_at"],
                     _canonical(content)))
        return copy.deepcopy(content)

    def _require(self, experiment_id: Any,
                 version: int | None = None) -> dict:
        record = self.get_experiment(experiment_id, version=version)
        if record is None:
            raise ValueError(
                f"unknown experiment: {experiment_id!r}"
                + (f" version {version}" if version else ""))
        return record

    # -- creation ---------------------------------------------------------
    def create_experiment(self, data: dict, *, actor: str = "",
                          note: str = "") -> dict:
        return self._create(data, actor=actor, note=note,
                            cloned_from=None)

    def _create(self, data: dict, *, actor: str, note: str,
                cloned_from: dict | None) -> dict:
        fields = self._normalise_input(data, creating=True)
        record_id = fields.pop("id", None) \
            or "exp-" + uuid.uuid4().hex[:12]
        with self._lock:
            exists = self._db.execute(
                "SELECT 1 FROM experiments WHERE experiment_id=?",
                (record_id,)).fetchone()
        if exists:
            raise ValueError(f"experiment id already exists: {record_id}")
        content = self._blank_record()
        content.update(fields)
        content.update({
            "id": record_id,
            "status": "draft",
            "version_created_at": _now(),
            "version_created_by": _text(actor, "actor",
                                        required=False, limit=200),
            "change_note": _text(note, "note", required=False),
            "cloned_from": cloned_from,
        })
        return self._insert_version(self._finalise(content))

    # -- reading ------------------------------------------------------------
    def get_experiment(self, experiment_id: Any,
                       version: int | None = None) -> dict | None:
        if not isinstance(experiment_id, str) or not experiment_id:
            raise ValueError("experiment_id is required")
        with self._lock:
            if version is None:
                row = self._db.execute(
                    "SELECT content_json FROM experiment_versions "
                    "WHERE experiment_id=? ORDER BY version DESC "
                    "LIMIT 1", (experiment_id,)).fetchone()
            else:
                if isinstance(version, bool) or not isinstance(
                        version, int) or version < 1:
                    raise ValueError("version must be an integer >= 1")
                row = self._db.execute(
                    "SELECT content_json FROM experiment_versions "
                    "WHERE experiment_id=? AND version=?",
                    (experiment_id, version)).fetchone()
        return json.loads(row["content_json"]) if row else None

    def history(self, experiment_id: Any) -> list[dict]:
        """Every version of a record, oldest first (full records)."""
        self._require(experiment_id)
        with self._lock:
            rows = self._db.execute(
                "SELECT content_json FROM experiment_versions "
                "WHERE experiment_id=? ORDER BY version",
                (experiment_id,)).fetchall()
        return [json.loads(row["content_json"]) for row in rows]

    def list_experiments(self, *, status: str | None = None,
                         data_origin: str | None = None) -> list[dict]:
        if status is not None and status not in STATUSES:
            raise ValueError(f"unknown status: {status!r}")
        origin = (require_data_origin(data_origin)
                  if data_origin is not None else None)
        with self._lock:
            rows = self._db.execute(
                "SELECT experiment_id FROM experiments "
                "ORDER BY created_at, experiment_id").fetchall()
        records = [self.get_experiment(row["experiment_id"])
                   for row in rows]
        return [record for record in records
                if (status is None or record["status"] == status)
                and (origin is None
                     or record["data_origin"] == origin)]

    # -- updates and lifecycle ---------------------------------------------
    def _apply_changes(self, current: dict, changes: dict) -> dict:
        fields = self._normalise_input(changes, creating=False)
        if "id" in fields:
            if fields.pop("id") != current["id"]:
                raise ValueError("experiment id cannot change")
        if "data_origin" in fields:
            if fields.pop("data_origin") != current["data_origin"]:
                raise ValueError(
                    "data_origin cannot change: a "
                    f"{current['data_origin']} record can never be "
                    "relabelled")
        if current["status"] != "draft":
            locked = [field for field in CONFIG_FIELDS
                      if field in fields
                      and fields[field] != current.get(field)]
            if locked:
                raise ValueError(
                    "configuration is fixed once approved; clone to "
                    "a new draft to change: " + ", ".join(locked))
        content = copy.deepcopy(current)
        content.update(fields)
        return content

    def update_experiment(self, experiment_id: Any, changes: dict, *,
                          actor: str = "", note: str = "",
                          expected_version: int | None = None) -> dict:
        """Append a new version with ``changes`` applied.

        The previous version is untouched. ``expected_version``
        guards against updating a record that moved on meanwhile.
        """
        with self._lock:
            current = self._require(experiment_id)
            if expected_version is not None \
                    and expected_version != current["version"]:
                raise ValueError(
                    f"version conflict: expected "
                    f"{expected_version}, current version is "
                    f"{current['version']}")
            content = self._apply_changes(current, changes)
            content.update({
                "version_created_at": _now(),
                "version_created_by": _text(
                    actor, "actor", required=False, limit=200),
                "change_note": _text(note, "note", required=False),
            })
            return self._insert_version(self._finalise(content))

    @staticmethod
    def _approval_gaps(content: dict) -> list[str]:
        gaps = []
        if not content.get("framework_config"):
            gaps.append("framework_config")
        if not content.get("hardware_config"):
            gaps.append("hardware_config")
        if not content.get("os_version"):
            gaps.append("os_version")
        if not content.get("tool_versions"):
            gaps.append("tool_versions")
        if not content.get("rule_versions"):
            gaps.append("rule_versions")
        if not content.get("initial_infrastructure_state"):
            gaps.append("initial_infrastructure_state")
        if not content.get("approved_scenario"):
            gaps.append("approved_scenario")
        if not content.get("independent_variables"):
            gaps.append("independent_variables")
        if not content.get("dependent_variables"):
            gaps.append("dependent_variables")
        if not content.get("expected_observations"):
            gaps.append("expected_observations")
        if not content.get("clock_sync"):
            gaps.append("clock_sync (source and uncertainty_ms)")
        return gaps

    def transition(self, experiment_id: Any, to_status: str, *,
                   actor: str = "", note: str = "",
                   at: Any = None,
                   updates: dict | None = None) -> dict:
        """Move a record through draft/approved/running/completed/
        aborted, as one new version. ``updates`` (for example the
        actual observations supplied at completion) are applied in
        the same version. ``at`` pins the start/end timestamp;
        otherwise the current UTC time is recorded.
        """
        if to_status not in STATUSES:
            raise ValueError(f"unknown status: {to_status!r}")
        with self._lock:
            current = self._require(experiment_id)
            allowed = TRANSITIONS[current["status"]]
            if to_status not in allowed:
                raise ValueError(
                    f"cannot move a {current['status']} experiment "
                    f"to {to_status}"
                    + (f"; allowed: {', '.join(allowed)}"
                       if allowed else "; it is terminal"))
            content = self._apply_changes(current, updates or {})
            moment = _timestamp(at, "at") or _now()
            if to_status == "approved":
                gaps = self._approval_gaps(content)
                if gaps:
                    raise ValueError(
                        "cannot approve an incomplete experiment; "
                        "missing: " + ", ".join(gaps))
            elif to_status == "running":
                content["started_at"] = content.get("started_at") \
                    or moment
            elif to_status == "completed":
                if not content.get("started_at"):
                    raise ValueError(
                        "cannot complete an experiment with no "
                        "started_at")
                if not content.get("actual_observations"):
                    raise ValueError(
                        "cannot complete without actual_observations")
                if not content.get("evidence_refs"):
                    raise ValueError(
                        "cannot complete without evidence_refs")
                content["ended_at"] = content.get("ended_at") or moment
            elif to_status == "aborted":
                if not (content.get("abort_reason") or note.strip()):
                    raise ValueError(
                        "aborting requires a reason (note or "
                        "abort_reason)")
                if not content.get("abort_reason"):
                    content["abort_reason"] = _text(note, "note")
                if content.get("started_at"):
                    content["ended_at"] = content.get("ended_at") \
                        or moment
            content.update({
                "status": to_status,
                "version_created_at": _now(),
                "version_created_by": _text(
                    actor, "actor", required=False, limit=200),
                "change_note": _text(note, "note", required=False),
            })
            return self._insert_version(self._finalise(content))

    def approve(self, experiment_id: Any, **kwargs: Any) -> dict:
        return self.transition(experiment_id, "approved", **kwargs)

    def start(self, experiment_id: Any, **kwargs: Any) -> dict:
        return self.transition(experiment_id, "running", **kwargs)

    def complete(self, experiment_id: Any, **kwargs: Any) -> dict:
        return self.transition(experiment_id, "completed", **kwargs)

    def abort(self, experiment_id: Any, reason: str = "",
              **kwargs: Any) -> dict:
        kwargs.setdefault("note", reason)
        return self.transition(experiment_id, "aborted", **kwargs)

    # -- templates and cloning ---------------------------------------------
    def _config_of(self, record: dict) -> dict:
        config = {field: copy.deepcopy(record.get(field))
                  for field in CONFIG_FIELDS}
        config.update({
            "title": record.get("title", ""),
            "data_origin": record["data_origin"],
            "limitations": copy.deepcopy(record.get("limitations", [])),
        })
        return config

    def create_template(self, name: str, *, experiment_id: Any = None,
                        config: dict | None = None,
                        version: int | None = None,
                        actor: str = "") -> dict:
        """Freeze a repeatable configuration as an immutable template.

        Source it from an existing experiment (optionally a specific
        version) or from a raw configuration object validated the
        same way as experiment creation.
        """
        name = _text(name, "template name", limit=200)
        if (experiment_id is None) == (config is None):
            raise ValueError(
                "supply exactly one of experiment_id or config")
        if experiment_id is not None:
            source = self._require(experiment_id, version=version)
            template_config = self._config_of(source)
            source_ref = {
                "experiment_id": source["id"],
                "version": source["version"],
                "content_hash": source["content_hash"],
            }
        else:
            fields = self._normalise_input(config, creating=True)
            fields.pop("id", None)
            for field in _RESULT_FIELDS:
                if fields.get(field):
                    raise ValueError(
                        f"a template carries no results; remove "
                        f"{field}")
                fields.pop(field, None)
            blank = self._blank_record()
            blank.update(fields)
            template_config = self._config_of(blank)
            source_ref = None
        template = {
            "template_id": "tpl-" + uuid.uuid4().hex[:12],
            "name": name,
            "data_origin": template_config["data_origin"],
            "data_label": _DATA_LABELS[template_config["data_origin"]],
            "is_lab": template_config["data_origin"] == "lab",
            "config": template_config,
            "source": source_ref,
            "created_at": _now(),
            "created_by": _text(actor, "actor", required=False,
                                limit=200),
        }
        template["config_fingerprint"] = config_fingerprint(
            {**template_config})
        template["content_hash"] = _sha256(
            {k: v for k, v in template.items() if k != "content_hash"})
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO experiment_templates VALUES "
                "(?,?,?,?,?,?,?)",
                (template["template_id"], name, template["data_origin"],
                 template["content_hash"],
                 template["config_fingerprint"], template["created_at"],
                 _canonical(template)))
        return copy.deepcopy(template)

    def get_template(self, template_id: Any) -> dict | None:
        if not isinstance(template_id, str) or not template_id:
            raise ValueError("template_id is required")
        with self._lock:
            row = self._db.execute(
                "SELECT content_json FROM experiment_templates "
                "WHERE template_id=?", (template_id,)).fetchone()
        return json.loads(row["content_json"]) if row else None

    def list_templates(self, *,
                       data_origin: str | None = None) -> list[dict]:
        origin = (require_data_origin(data_origin)
                  if data_origin is not None else None)
        with self._lock:
            rows = self._db.execute(
                "SELECT content_json FROM experiment_templates "
                "ORDER BY created_at, template_id").fetchall()
        templates = [json.loads(row["content_json"]) for row in rows]
        return [t for t in templates
                if origin is None or t["data_origin"] == origin]

    def _clone_from_config(self, config: dict, cloned_from: dict,
                           overrides: dict | None,
                           actor: str, note: str) -> dict:
        overrides = dict(overrides or {})
        carried = [field for field in _RESULT_FIELDS
                   if overrides.get(field)]
        if carried:
            raise ValueError(
                "a clone starts with no results; remove: "
                + ", ".join(carried))
        for field in _RESULT_FIELDS:
            overrides.pop(field, None)
        if "status" in overrides and overrides["status"] != "draft":
            raise ValueError("a clone always starts as 'draft'")
        overrides.pop("status", None)
        data = copy.deepcopy(config)
        data.update(overrides)
        return self._create(data, actor=actor, note=note,
                            cloned_from=cloned_from)

    def clone_experiment(self, experiment_id: Any, *,
                         overrides: dict | None = None,
                         version: int | None = None,
                         actor: str = "", note: str = "") -> dict:
        """Repeat an experiment: new draft, same configuration.

        Status, timestamps, actual observations, evidence and
        measurements are reset; ``data_origin`` is preserved, so a
        fixture clone is still a fixture. Config overrides are
        allowed and change the ``config_fingerprint`` accordingly.
        """
        source = self._require(experiment_id, version=version)
        if overrides and "data_origin" in overrides and \
                require_data_origin(overrides["data_origin"]) \
                != source["data_origin"]:
            raise ValueError(
                "data_origin cannot change: a "
                f"{source['data_origin']} record can never be "
                "relabelled")
        return self._clone_from_config(
            self._config_of(source),
            {"experiment_id": source["id"],
             "version": source["version"],
             "content_hash": source["content_hash"]},
            overrides, actor, note)

    def create_from_template(self, template_id: Any, *,
                             overrides: dict | None = None,
                             actor: str = "", note: str = "") -> dict:
        template = self.get_template(template_id)
        if template is None:
            raise ValueError(f"unknown experiment template: "
                             f"{template_id!r}")
        if overrides and "data_origin" in overrides and \
                require_data_origin(overrides["data_origin"]) \
                != template["data_origin"]:
            raise ValueError(
                "data_origin cannot change: a "
                f"{template['data_origin']} template can never "
                "produce a relabelled record")
        return self._clone_from_config(
            template["config"],
            {"template_id": template["template_id"],
             "content_hash": template["content_hash"]},
            overrides, actor, note)

    # -- integrity ------------------------------------------------------------
    def verify(self, experiment_id: Any) -> dict:
        """Recompute every version hash and the parent chain.

        Detects edited content, edited hashes, missing or reordered
        versions, and a current-version pointer or status/origin
        index that disagrees with the stored versions.
        """
        if not isinstance(experiment_id, str) or not experiment_id:
            raise ValueError("experiment_id is required")
        with self._lock:
            head = self._db.execute(
                "SELECT * FROM experiments WHERE experiment_id=?",
                (experiment_id,)).fetchone()
            if head is None:
                raise ValueError(
                    f"unknown experiment: {experiment_id!r}")
            rows = self._db.execute(
                "SELECT * FROM experiment_versions "
                "WHERE experiment_id=? ORDER BY version",
                (experiment_id,)).fetchall()
        failures: list[dict] = []

        def fail(version: Any, reason: str) -> None:
            failures.append({"version": version, "reason": reason})

        if not rows:
            fail(None, "experiment has no stored versions")
        previous_hash: str | None = None
        latest: dict | None = None
        for index, row in enumerate(rows, start=1):
            version = row["version"]
            if version != index:
                fail(version, f"version sequence gap: expected "
                              f"version {index}")
            try:
                content = json.loads(row["content_json"])
            except (ValueError, TypeError):
                fail(version, "stored content is not valid JSON")
                continue
            latest = content
            recomputed = _sha256(
                {k: v for k, v in content.items()
                 if k != "content_hash"})
            if content.get("content_hash") != recomputed:
                fail(version, "content hash does not match content")
            if row["content_hash"] != content.get("content_hash"):
                fail(version, "indexed hash does not match content")
            if content.get("version") != version:
                fail(version, "content version does not match row")
            expected_parent = index - 1 or None
            if content.get("parent_version") != expected_parent \
                    or row["parent_version"] != expected_parent:
                fail(version, "parent_version link is broken")
            if content.get("parent_hash") != previous_hash \
                    or row["parent_hash"] != previous_hash:
                fail(version, "parent_hash link is broken")
            if content.get("id") != experiment_id:
                fail(version, "content id does not match experiment")
            if content.get("data_origin") != head["data_origin"]:
                fail(version, "data_origin changed between versions")
            if content.get("config_fingerprint") != \
                    config_fingerprint(content):
                fail(version, "config fingerprint does not match "
                              "configuration")
            previous_hash = content.get("content_hash")
        if rows and head["current_version"] != rows[-1]["version"]:
            fail(head["current_version"],
                 "current_version pointer does not match the "
                 "latest stored version")
        if latest is not None and latest.get("status") != head["status"]:
            fail(latest.get("version"),
                 "indexed status does not match latest version")
        return {
            "experiment_id": experiment_id,
            "data_origin": head["data_origin"],
            "data_label": _DATA_LABELS[head["data_origin"]],
            "valid": not failures,
            "checked_versions": len(rows),
            "current_version": head["current_version"],
            "failures": failures,
        }

    def verify_template(self, template_id: Any) -> dict:
        template = self.get_template(template_id)
        if template is None:
            raise ValueError(
                f"unknown experiment template: {template_id!r}")
        recomputed = _sha256(
            {k: v for k, v in template.items() if k != "content_hash"})
        fingerprint = config_fingerprint(template["config"])
        failures = []
        if template.get("content_hash") != recomputed:
            failures.append("content hash does not match content")
        if template.get("config_fingerprint") != fingerprint:
            failures.append(
                "config fingerprint does not match configuration")
        return {
            "template_id": template_id,
            "data_origin": template["data_origin"],
            "valid": not failures,
            "failures": failures,
        }

    def summary(self) -> dict:
        records = self.list_experiments()
        return {
            "total": len(records),
            "by_status": {status: sum(
                1 for r in records if r["status"] == status)
                for status in STATUSES},
            "by_data_origin": {origin: sum(
                1 for r in records if r["data_origin"] == origin)
                for origin in DATA_ORIGINS},
            "templates": len(self.list_templates()),
        }


__all__ = [
    "DATA_ORIGINS", "STATUSES", "TRANSITIONS", "TERMINAL_STATUSES",
    "FRAMEWORK_DESIGNS", "CONFIG_FIELDS",
    "ExperimentEngine", "require_data_origin", "config_fingerprint",
]
