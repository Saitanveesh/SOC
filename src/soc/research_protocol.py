"""Research protocol controls: blinding, consent gates, protocol freeze.

This module holds the procedural controls around an evaluation, as
opposed to the experiment records themselves
(``experiment_engine``) and the numbers computed from them
(``statistics_engine``):

* **Blinded evaluation.** Configurations are presented to analysts
  under blinded labels ("Condition A", ...). The label-to-config
  mapping is sealed until the scores are locked: the public record
  carries only a salted HMAC-SHA-256 commitment to it, and neither
  the assignment seed nor the private salt is exposed, so the
  mapping cannot be replayed from the seed or brute-forced over
  the known configuration ids. Seed and salt are revealed at
  unblinding, where the commitment is verified first. Unblinding
  before the lock is refused and the attempt is logged; it is
  never silently allowed.
* **Analyst records and gates.** Analyst experience, institutional
  approval and participant consent are recorded explicitly. An
  analyst task cannot be marked final without an institutional
  approval id on record (unexpired at finalisation), recorded
  participant consent (a refusal cannot be silently overwritten;
  consent may be withdrawn, with the history retained), an analyst
  experience record, and a frozen (or re-approved) protocol.
* **Unfavourable results are records, not deletions.** Failed
  experiments, incorrect conclusions, missing measurements and
  negative results are first-class record types. Excluding one from
  statistics (or export) requires a reason and a sensitivity note;
  the record itself is always retained and listed, and reinstating
  it retains the full exclusion history on the record.
* **Versioning.** Configuration, software release, measurement
  definition and evidence manifest versions are recorded with a
  content hash, so a later reader can tell exactly what produced a
  result and detect a swapped artefact under the same version name.
* **Protocol freeze.** Freezing pins the protocol content hash,
  timestamp and approver. Any post-freeze change creates a new
  protocol version and blocks final marking until the new version
  is re-approved. Development, pilot and final data are kept
  separate: final statistics refuse pilot/development input unless
  the analysis is explicitly labelled a sensitivity analysis.
* **Task order.** Randomized and counterbalanced task orders are
  generated from a recorded seed, so the order an analyst saw can
  be reproduced exactly.

Note on naming: ``data_origin`` here is the protocol stage
(``"development"`` / ``"pilot"`` / ``"final"``). That is a
different axis from ``experiment_engine`` provenance
(``"lab"`` / ``"development_fixture"``); neither substitutes for
the other, and neither has a default.

All records are plain JSON-serializable dicts. Standard library
only, offline. Gate refusals raise :class:`ProtocolGateError`
(a ``ValueError``) naming every blocker, and are written to the
audit log.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import math
import random
import re
import secrets
from datetime import datetime, timezone
from typing import Any

PROTOCOL_DATA_ORIGINS = ("development", "pilot", "final")

OUTCOME_RECORD_TYPES = (
    "failed_experiment",
    "incorrect_conclusion",
    "missing_measurement",
    "negative_result",
)

VERSION_KINDS = (
    "config",
    "software_release",
    "measurement_definition",
    "evidence_manifest",
)

TASK_ORDER_METHODS = ("randomized", "counterbalanced")

PROTOCOL_STATUSES = ("draft", "frozen", "pending_reapproval", "approved")

_EXCLUSION_SCOPES = ("statistics", "export", "both")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


class ProtocolGateError(ValueError):
    """A procedural gate refused an action; ``blockers`` says why."""

    def __init__(self, message: str, blockers: list[str] | None = None):
        super().__init__(message)
        self.blockers = list(blockers or [])


class BlindingError(ProtocolGateError):
    """An action would break blinding (e.g. unblind before lock)."""


# -- shared validation helpers (same conventions as experiment_engine) -------


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def content_hash(value: Any) -> str:
    """SHA-256 of the canonical JSON encoding of ``value``."""
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _sealed_mapping_hash(mapping: dict, salt: str) -> str:
    """Salted commitment to a sealed mapping (HMAC-SHA-256).

    The salt is private until unblinding. Without it the commitment
    cannot be brute-forced over the (small, known) set of possible
    label-to-config permutations, unlike a plain content hash.
    """
    return hmac.new(
        bytes.fromhex(salt), _canonical(mapping).encode("utf-8"),
        hashlib.sha256).hexdigest()


def _parse_timestamp(text: str) -> datetime:
    probe = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    return datetime.fromisoformat(probe)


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


def _identifier(value: Any, field: str) -> str:
    text = _text(value, field, limit=128)
    if not _ID_RE.match(text):
        raise ValueError(
            f"{field} must start alphanumeric and contain only "
            "letters, digits, '.', '_' or '-'"
        )
    return text


def _json_clean(value: Any, field: str) -> Any:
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


def _timestamp(value: Any, field: str = "timestamp") -> str:
    if value is None:
        return _now()
    text = _text(value, field, limit=64)
    probe = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(probe)
    except ValueError:
        raise ValueError(f"{field} must be an ISO-8601 timestamp") from None
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must carry a timezone")
    return text


def require_protocol_data_origin(value: Any) -> str:
    """Validate a protocol-stage origin; there is no default."""
    if value not in PROTOCOL_DATA_ORIGINS:
        raise ValueError(
            "data_origin must be one of "
            + ", ".join(PROTOCOL_DATA_ORIGINS)
            + f"; got {value!r}"
        )
    return value


def _seed(value: Any) -> Any:
    if value is None or isinstance(value, bool) or not isinstance(
        value, (int, str)
    ):
        raise ValueError(
            "seed is required (integer or text) and is recorded with "
            "the generated order"
        )
    if isinstance(value, str):
        value = _text(value, "seed", limit=200)
    return value


def _task_list(tasks: Any) -> list[str]:
    if isinstance(tasks, (str, bytes)) or tasks is None:
        raise ValueError("tasks must be a list of task identifiers")
    try:
        items = list(tasks)
    except TypeError:
        raise ValueError("tasks must be a list of task identifiers") from None
    cleaned = [_identifier(item, "task") for item in items]
    if not cleaned:
        raise ValueError("tasks must not be empty")
    if len(set(cleaned)) != len(cleaned):
        raise ValueError("tasks lists a task twice")
    return cleaned


# -- task order generation ----------------------------------------------------


def randomized_task_order(tasks: Any, *, seed: Any) -> dict:
    """One shuffled task order, reproducible from the recorded seed."""
    cleaned = _task_list(tasks)
    seed = _seed(seed)
    order = list(cleaned)
    random.Random(seed).shuffle(order)
    return {
        "method": "randomized",
        "seed": seed,
        "tasks": cleaned,
        "order": order,
    }


def counterbalanced_task_order(tasks: Any, *, seed: Any,
                               participants: int) -> dict:
    """Counterbalanced orders: seeded base order, then rotations.

    Participant ``i`` receives the base order rotated by ``i``
    positions, so over any full cycle of ``len(tasks)`` participants
    every task occupies every position exactly once. A participant
    count that is not a multiple of the task count leaves the last
    partial cycle unbalanced; that is reported, not hidden.
    """
    cleaned = _task_list(tasks)
    seed = _seed(seed)
    if isinstance(participants, bool) or not isinstance(participants, int):
        raise ValueError("participants must be an integer")
    if participants < 1:
        raise ValueError("participants must be at least 1")
    if len(cleaned) < 2:
        raise ValueError("counterbalancing needs at least two tasks")
    base = list(cleaned)
    random.Random(seed).shuffle(base)
    assignments = []
    for index in range(participants):
        shift = index % len(base)
        assignments.append({
            "participant_index": index,
            "order": base[shift:] + base[:shift],
        })
    warnings = []
    if participants % len(base):
        warnings.append(
            f"{participants} participants is not a multiple of "
            f"{len(base)} tasks: position balance is incomplete"
        )
    return {
        "method": "counterbalanced",
        "seed": seed,
        "tasks": cleaned,
        "base_order": base,
        "assignments": assignments,
        "warnings": warnings,
    }


def generate_task_order(tasks: Any, *, seed: Any,
                        method: str = "randomized",
                        participants: int = 1) -> dict:
    """Dispatch to the randomized or counterbalanced generator."""
    if method not in TASK_ORDER_METHODS:
        raise ValueError(
            "method must be one of " + ", ".join(TASK_ORDER_METHODS)
        )
    if method == "randomized":
        return randomized_task_order(tasks, seed=seed)
    return counterbalanced_task_order(
        tasks, seed=seed, participants=participants
    )


# -- version records ------------------------------------------------------------


def version_record(kind: str, identifier: Any, version: Any, *,
                   content: Any = None, content_digest: Any = None,
                   recorded_by: Any, at: Any = None) -> dict:
    """A version + hash record for one artefact.

    Exactly one of ``content`` (hashed here) or ``content_digest``
    (a precomputed SHA-256 hex digest) must be supplied: a version
    name without a hash cannot detect a swapped artefact.
    """
    if kind not in VERSION_KINDS:
        raise ValueError(
            "kind must be one of " + ", ".join(VERSION_KINDS)
        )
    if (content is None) == (content_digest is None):
        raise ValueError(
            "supply exactly one of content or content_digest"
        )
    if content is not None:
        digest = content_hash(_json_clean(content, "content"))
    else:
        digest = _text(content_digest, "content_digest", limit=64).lower()
        if not _HASH_RE.match(digest):
            raise ValueError(
                "content_digest must be a SHA-256 hex digest (64 hex "
                "characters)"
            )
    record = {
        "kind": kind,
        "identifier": _identifier(identifier, "identifier"),
        "version": _text(version, "version", limit=200),
        "content_hash": digest,
        "recorded_by": _text(recorded_by, "recorded_by", limit=200),
        "recorded_at": _timestamp(at, "recorded_at"),
    }
    record["record_hash"] = content_hash(record)
    return record


def config_version_record(identifier: Any, version: Any, **kwargs: Any) -> dict:
    return version_record("config", identifier, version, **kwargs)


def software_release_record(identifier: Any, version: Any,
                            **kwargs: Any) -> dict:
    return version_record("software_release", identifier, version, **kwargs)


def measurement_definition_record(identifier: Any, version: Any,
                                  **kwargs: Any) -> dict:
    return version_record(
        "measurement_definition", identifier, version, **kwargs
    )


def evidence_manifest_record(identifier: Any, version: Any,
                             **kwargs: Any) -> dict:
    return version_record("evidence_manifest", identifier, version, **kwargs)


def verify_version_record(record: dict, *, content: Any = None) -> dict:
    """Check a version record's own hash, and content if supplied."""
    if not isinstance(record, dict):
        raise ValueError("record must be an object")
    body = {k: v for k, v in record.items() if k != "record_hash"}
    problems = []
    if record.get("record_hash") != content_hash(body):
        problems.append("record_hash does not match record content")
    if content is not None:
        actual = content_hash(_json_clean(content, "content"))
        if actual != record.get("content_hash"):
            problems.append(
                "content hash does not match the recorded content_hash"
            )
    return {"valid": not problems, "problems": problems}


# -- statistics input separation ------------------------------------------------


def check_statistics_inputs(records: Any, *, purpose: str = "final",
                            sensitivity_label: Any = None) -> dict:
    """Gate a set of records before statistics are computed over it.

    Development / pilot / final data must not mix. For
    ``purpose="final"`` every included record must be final-stage.
    The only way through with other-stage or mixed input is an
    explicit ``sensitivity_label``; the result is then stamped as a
    sensitivity analysis and never as final. Records flagged
    ``include_in_statistics=False`` are partitioned out and listed,
    never silently counted. A record without a valid
    ``data_origin`` is refused outright -- origin has no default.
    """
    if purpose not in PROTOCOL_DATA_ORIGINS:
        raise ValueError(
            "purpose must be one of " + ", ".join(PROTOCOL_DATA_ORIGINS)
        )
    label = _text(sensitivity_label, "sensitivity_label",
                  required=False, limit=500)
    if records is None or isinstance(records, (str, bytes, dict)):
        raise ValueError("records must be a list of record objects")
    items = list(records)
    included, excluded = [], []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("records must be a list of record objects")
        origin = require_protocol_data_origin(item.get("data_origin"))
        entry = {"id": item.get("id"), "data_origin": origin}
        if item.get("include_in_statistics", True) is False:
            excluded.append(entry)
        else:
            included.append(entry)
    if not included:
        raise ProtocolGateError(
            "no records are included in statistics; nothing to compute",
            blockers=["no included records"],
        )
    origins = sorted({entry["data_origin"] for entry in included})
    counts = {origin: sum(1 for e in included
                           if e["data_origin"] == origin)
              for origin in origins}
    blockers = []
    if len(origins) > 1:
        blockers.append(
            "mixed data_origin in one analysis: " + ", ".join(origins)
        )
    if purpose == "final" and origins != ["final"]:
        blockers.append(
            "final statistics require final-stage data only; got "
            + ", ".join(origins)
        )
    if blockers and not label:
        raise ProtocolGateError(
            "statistics input refused: " + "; ".join(blockers)
            + ". Supply an explicit sensitivity_label to run this "
              "as a labelled sensitivity analysis instead.",
            blockers=blockers,
        )
    sensitivity = bool(blockers)
    return {
        "allowed": True,
        "purpose": purpose,
        "origins": origins,
        "counts_by_origin": counts,
        "included_ids": [e["id"] for e in included],
        "excluded_ids": [e["id"] for e in excluded],
        "sensitivity_analysis": sensitivity,
        "sensitivity_label": label if sensitivity else "",
        "is_final": purpose == "final" and not sensitivity,
        "warnings": (
            ["sensitivity analysis over non-final or mixed-stage "
             "data; do not quote as a final result"] if sensitivity
            else []
        ),
    }


# -- the protocol registry --------------------------------------------------------


class ResearchProtocol:
    """Procedural controls for one research protocol.

    State is held in memory as plain dicts; ``to_dict()`` exports
    the public state. The sealed blinded mapping is deliberately
    absent from every exported record until unblinding.
    """

    def __init__(self, protocol_id: Any, title: Any,
                 content: Any = None, *, created_by: Any,
                 at: Any = None):
        self._protocol_id = _identifier(protocol_id, "protocol_id")
        self._title = _text(title, "title", limit=500)
        if content is None:
            content = {}
        if not isinstance(content, dict):
            raise ValueError("content must be an object")
        self._content = _json_clean(content, "content")
        self._version = 1
        self._status = "draft"
        self._created_by = _text(created_by, "created_by", limit=200)
        self._created_at = _timestamp(at, "created_at")
        self._freeze_record: dict | None = None
        self._freeze_history: list[dict] = []
        self._approvals: list[dict] = []
        self._changes: list[dict] = []
        self._audit: list[dict] = []
        self._evaluations: dict[str, dict] = {}
        self._sealed_mappings: dict[str, dict[str, str]] = {}
        self._analysts: dict[str, dict] = {}
        self._institutional_approvals: dict[str, dict] = {}
        self._consents: dict[str, dict] = {}
        self._tasks: dict[str, dict] = {}
        self._outcomes: dict[str, dict] = {}
        self._versions: dict[tuple[str, str, str], dict] = {}
        self._log("protocol_created", actor=self._created_by,
                  at=self._created_at,
                  detail=f"version {self._version}")

    # -- plumbing -----------------------------------------------------------

    def _log(self, event: str, *, actor: Any, at: Any = None,
             detail: str = "") -> dict:
        entry = {
            "event": event,
            "actor": _text(actor, "actor", limit=200),
            "at": _timestamp(at, "at"),
            "detail": detail,
        }
        self._audit.append(entry)
        return entry

    def audit_log(self) -> list[dict]:
        return copy.deepcopy(self._audit)

    @property
    def protocol_id(self) -> str:
        return self._protocol_id

    @property
    def version(self) -> int:
        return self._version

    @property
    def status(self) -> str:
        return self._status

    def content_hash(self) -> str:
        return content_hash({
            "protocol_id": self._protocol_id,
            "version": self._version,
            "content": self._content,
        })

    def to_dict(self) -> dict:
        """Public state. Sealed mappings appear only once unblinded."""
        evaluations = []
        for evaluation in self._evaluations.values():
            public = copy.deepcopy(evaluation)
            if not public["unblinded"]:
                for sealed in ("mapping", "seed", "sealed_salt"):
                    public.pop(sealed, None)
            evaluations.append(public)
        return {
            "protocol_id": self._protocol_id,
            "title": self._title,
            "version": self._version,
            "status": self._status,
            "content": copy.deepcopy(self._content),
            "content_hash": self.content_hash(),
            "created_by": self._created_by,
            "created_at": self._created_at,
            "freeze_record": copy.deepcopy(self._freeze_record),
            "freeze_history": copy.deepcopy(self._freeze_history),
            "approvals": copy.deepcopy(self._approvals),
            "changes": copy.deepcopy(self._changes),
            "evaluations": evaluations,
            "analysts": copy.deepcopy(list(self._analysts.values())),
            "institutional_approvals": copy.deepcopy(
                list(self._institutional_approvals.values())),
            "consents": copy.deepcopy(list(self._consents.values())),
            "analyst_tasks": copy.deepcopy(list(self._tasks.values())),
            "outcome_records": copy.deepcopy(
                list(self._outcomes.values())),
            "version_records": copy.deepcopy(
                list(self._versions.values())),
            "audit_log": self.audit_log(),
        }

    # -- freeze / amend / re-approve -----------------------------------------

    def freeze(self, *, approver: Any, at: Any = None) -> dict:
        """Freeze the current version: hash + timestamp + approver."""
        if self._status == "frozen":
            raise ProtocolGateError(
                "protocol version is already frozen; amend it to "
                "create a new version instead of re-freezing",
                blockers=["already frozen"],
            )
        if self._status == "pending_reapproval":
            raise ProtocolGateError(
                "protocol has post-freeze changes awaiting "
                "re-approval; use approve(), not freeze()",
                blockers=["pending re-approval"],
            )
        if self._status == "approved":
            raise ProtocolGateError(
                "protocol version is already approved; amend it to "
                "create a new version",
                blockers=["already approved"],
            )
        record = {
            "protocol_id": self._protocol_id,
            "protocol_version": self._version,
            "content_hash": self.content_hash(),
            "frozen_at": _timestamp(at, "frozen_at"),
            "approver": _text(approver, "approver", limit=200),
        }
        record["freeze_hash"] = content_hash(record)
        self._freeze_record = record
        self._freeze_history.append(copy.deepcopy(record))
        self._status = "frozen"
        self._log("protocol_frozen", actor=record["approver"],
                  at=record["frozen_at"],
                  detail=f"version {self._version} "
                         f"{record['content_hash'][:12]}")
        return copy.deepcopy(record)

    def amend(self, changes: Any, *, changed_by: Any, reason: Any,
              at: Any = None) -> dict:
        """Change protocol content.

        In draft this edits the draft. Once frozen/approved, a
        change creates a new protocol version, retires the freeze,
        and blocks final marking until re-approved -- the frozen
        version is never edited in place.
        """
        if not isinstance(changes, dict) or not changes:
            raise ValueError("changes must be a non-empty object")
        changes = _json_clean(changes, "changes")
        actor = _text(changed_by, "changed_by", limit=200)
        reason = _text(reason, "reason")
        when = _timestamp(at, "changed_at")
        previous_version = self._version
        post_freeze = self._status in ("frozen", "approved",
                                       "pending_reapproval")
        self._content = {**self._content, **changes}
        if post_freeze:
            self._version += 1
            self._status = "pending_reapproval"
            self._freeze_record = None
        change = {
            "from_version": previous_version,
            "to_version": self._version,
            "changed_fields": sorted(changes),
            "changed_by": actor,
            "reason": reason,
            "changed_at": when,
            "post_freeze": post_freeze,
            "content_hash": self.content_hash(),
        }
        self._changes.append(change)
        self._log("protocol_amended", actor=actor, at=when,
                  detail=f"version {previous_version} -> "
                         f"{self._version}; {reason}")
        return copy.deepcopy(change)

    def approve(self, *, approver: Any, at: Any = None) -> dict:
        """Re-approve a post-freeze version, unblocking final marking."""
        if self._status != "pending_reapproval":
            raise ProtocolGateError(
                f"nothing to re-approve: protocol status is "
                f"{self._status!r}",
                blockers=[f"status is {self._status}"],
            )
        record = {
            "protocol_id": self._protocol_id,
            "protocol_version": self._version,
            "content_hash": self.content_hash(),
            "approved_at": _timestamp(at, "approved_at"),
            "approver": _text(approver, "approver", limit=200),
            "kind": "reapproval_after_change",
        }
        record["approval_hash"] = content_hash(record)
        self._approvals.append(record)
        self._status = "approved"
        self._log("protocol_reapproved", actor=record["approver"],
                  at=record["approved_at"],
                  detail=f"version {self._version}")
        return copy.deepcopy(record)

    def final_blockers(self) -> list[str]:
        """Protocol-level reasons final marking is currently blocked."""
        if self._status == "draft":
            return ["protocol is not frozen"]
        if self._status == "pending_reapproval":
            return [
                f"protocol version {self._version} changed after "
                "freeze and has not been re-approved"
            ]
        return []

    # -- blinded evaluation ----------------------------------------------------

    def create_blinded_evaluation(self, evaluation_id: Any,
                                  config_ids: Any, *,
                                  created_by: Any, seed: Any = None,
                                  at: Any = None) -> dict:
        """Seal a blinded-label mapping for ``config_ids``.

        The returned record carries only the blinded labels and a
        salted HMAC commitment to the sealed mapping -- never the
        config identities, the assignment ``seed``, or the private
        salt, any of which would let a reader recover the mapping
        before the scores lock. Seed and salt stay sealed with the
        mapping and are revealed at unblinding, so the assignment
        is reproducible and the commitment verifiable from then on.
        Without a seed the assignment is shuffled from system
        randomness.
        """
        evaluation_id = _identifier(evaluation_id, "evaluation_id")
        if evaluation_id in self._evaluations:
            raise ValueError(f"evaluation {evaluation_id!r} already exists")
        if isinstance(config_ids, (str, bytes)) or config_ids is None:
            raise ValueError("config_ids must be a list of identifiers")
        configs = [_identifier(c, "config_id") for c in config_ids]
        if len(configs) < 2:
            raise ValueError(
                "blinded evaluation needs at least two configurations"
            )
        if len(set(configs)) != len(configs):
            raise ValueError("config_ids lists a configuration twice")
        if len(configs) > 26:
            raise ValueError("at most 26 configurations (labels A-Z)")
        shuffled = list(configs)
        if seed is not None:
            seed = _seed(seed)
            random.Random(seed).shuffle(shuffled)
        else:
            random.SystemRandom().shuffle(shuffled)
        labels = [f"Condition {chr(ord('A') + i)}"
                  for i in range(len(configs))]
        mapping = dict(zip(labels, shuffled))
        salt = secrets.token_hex(32)
        evaluation = {
            "evaluation_id": evaluation_id,
            "blinded_labels": labels,
            "sealed_mapping_hash": _sealed_mapping_hash(mapping, salt),
            "created_by": _text(created_by, "created_by", limit=200),
            "created_at": _timestamp(at, "created_at"),
            "scores": [],
            "scores_locked": False,
            "lock_record": None,
            "unblinded": False,
            "unblinded_by": None,
            "unblinded_at": None,
            "unblind_attempts": [],
        }
        self._evaluations[evaluation_id] = evaluation
        # Sealed material lives outside the evaluation record, so no
        # copy of that record can leak it before unblinding.
        self._sealed_mappings[evaluation_id] = {
            "mapping": mapping, "salt": salt, "seed": seed,
        }
        self._log("blinded_evaluation_created",
                  actor=evaluation["created_by"],
                  at=evaluation["created_at"],
                  detail=f"{evaluation_id}: {len(labels)} labels sealed")
        return self._public_evaluation(evaluation)

    def _evaluation(self, evaluation_id: Any) -> dict:
        evaluation_id = _identifier(evaluation_id, "evaluation_id")
        try:
            return self._evaluations[evaluation_id]
        except KeyError:
            raise ValueError(
                f"unknown evaluation {evaluation_id!r}"
            ) from None

    def _public_evaluation(self, evaluation: dict) -> dict:
        public = copy.deepcopy(evaluation)
        if not public["unblinded"]:
            for sealed in ("mapping", "seed", "sealed_salt"):
                public.pop(sealed, None)
        return public

    def get_blinded_evaluation(self, evaluation_id: Any) -> dict:
        return self._public_evaluation(self._evaluation(evaluation_id))

    def record_score(self, evaluation_id: Any, blinded_label: Any,
                     *, analyst_id: Any, score: Any,
                     at: Any = None) -> dict:
        """Record one score against a blinded label only."""
        evaluation = self._evaluation(evaluation_id)
        label = _text(blinded_label, "blinded_label", limit=64)
        if label not in evaluation["blinded_labels"]:
            raise ValueError(
                f"unknown blinded label {label!r} for this evaluation"
            )
        if evaluation["scores_locked"]:
            raise ProtocolGateError(
                "scores are locked; no further scores can be recorded",
                blockers=["scores locked"],
            )
        if isinstance(score, bool) or not isinstance(
            score, (int, float, dict)
        ):
            raise ValueError("score must be a number or an object")
        if isinstance(score, float) and not math.isfinite(score):
            raise ValueError("score must be finite")
        record = {
            "evaluation_id": evaluation["evaluation_id"],
            "blinded_label": label,
            "analyst_id": _identifier(analyst_id, "analyst_id"),
            "score": _json_clean(score, "score"),
            "recorded_at": _timestamp(at, "recorded_at"),
        }
        evaluation["scores"].append(record)
        return copy.deepcopy(record)

    def scoring_records(self, evaluation_id: Any) -> list[dict]:
        """Scores as analysts see them: labels, never config identity."""
        evaluation = self._evaluation(evaluation_id)
        return copy.deepcopy(evaluation["scores"])

    def lock_scores(self, evaluation_id: Any, *, locked_by: Any,
                    at: Any = None) -> dict:
        """Lock scores; every blinded label must be scored first."""
        evaluation = self._evaluation(evaluation_id)
        if evaluation["scores_locked"]:
            raise ProtocolGateError(
                "scores are already locked", blockers=["already locked"]
            )
        scored = {s["blinded_label"] for s in evaluation["scores"]}
        missing = [label for label in evaluation["blinded_labels"]
                   if label not in scored]
        if missing:
            raise ProtocolGateError(
                "cannot lock: unscored blinded labels: "
                + ", ".join(missing),
                blockers=[f"unscored label {label}" for label in missing],
            )
        record = {
            "evaluation_id": evaluation["evaluation_id"],
            "score_count": len(evaluation["scores"]),
            "scores_hash": content_hash(evaluation["scores"]),
            "sealed_mapping_hash": evaluation["sealed_mapping_hash"],
            "locked_by": _text(locked_by, "locked_by", limit=200),
            "locked_at": _timestamp(at, "locked_at"),
        }
        record["lock_hash"] = content_hash(record)
        evaluation["scores_locked"] = True
        evaluation["lock_record"] = record
        self._log("scores_locked", actor=record["locked_by"],
                  at=record["locked_at"],
                  detail=evaluation["evaluation_id"])
        return copy.deepcopy(record)

    def unblind(self, evaluation_id: Any, *, requested_by: Any,
                at: Any = None) -> dict:
        """Reveal the label mapping -- only after scores are locked.

        An attempt before the lock is refused, recorded on the
        evaluation and in the audit log, and reveals nothing.
        """
        evaluation = self._evaluation(evaluation_id)
        actor = _text(requested_by, "requested_by", limit=200)
        when = _timestamp(at, "requested_at")
        if not evaluation["scores_locked"]:
            attempt = {
                "requested_by": actor,
                "requested_at": when,
                "outcome": "refused_scores_not_locked",
            }
            evaluation["unblind_attempts"].append(attempt)
            self._log("unblind_refused", actor=actor, at=when,
                      detail=f"{evaluation['evaluation_id']}: scores "
                             "not locked")
            raise BlindingError(
                "unblinding refused: scores are not locked yet; "
                "the attempt has been logged",
                blockers=["scores not locked"],
            )
        sealed = self._sealed_mappings[evaluation["evaluation_id"]]
        mapping = sealed["mapping"]
        if not hmac.compare_digest(
                _sealed_mapping_hash(mapping, sealed["salt"]),
                evaluation["sealed_mapping_hash"]):
            raise BlindingError(
                "sealed mapping hash mismatch; mapping not revealed",
                blockers=["sealed mapping tampered"],
            )
        if not evaluation["unblinded"]:
            evaluation["unblinded"] = True
            evaluation["unblinded_by"] = actor
            evaluation["unblinded_at"] = when
            evaluation["mapping"] = copy.deepcopy(mapping)
            # Revealed only now: the seed makes the assignment
            # reproducible and the salt lets anyone verify the
            # commitment that was published before the lock.
            evaluation["seed"] = sealed["seed"]
            evaluation["sealed_salt"] = sealed["salt"]
        evaluation["unblind_attempts"].append({
            "requested_by": actor,
            "requested_at": when,
            "outcome": "unblinded",
        })
        self._log("unblinded", actor=actor, at=when,
                  detail=evaluation["evaluation_id"])
        return {
            "evaluation_id": evaluation["evaluation_id"],
            "mapping": copy.deepcopy(mapping),
            "sealed_mapping_hash": evaluation["sealed_mapping_hash"],
            "sealed_salt": sealed["salt"],
            "seed": sealed["seed"],
            "commitment": "HMAC-SHA256(key=sealed_salt, "
                          "message=canonical JSON mapping)",
            "lock_record": copy.deepcopy(evaluation["lock_record"]),
            "unblinded_by": evaluation["unblinded_by"],
            "unblinded_at": evaluation["unblinded_at"],
        }

    # -- analyst experience, approval, consent --------------------------------

    def record_analyst_experience(self, analyst_id: Any, *,
                                  years_experience: Any, role: Any,
                                  prior_systems: Any = None,
                                  training: Any = None,
                                  recorded_by: Any = None,
                                  at: Any = None) -> dict:
        analyst_id = _identifier(analyst_id, "analyst_id")
        if isinstance(years_experience, bool) or not isinstance(
            years_experience, (int, float)
        ) or not math.isfinite(years_experience) \
                or years_experience < 0:
            raise ValueError(
                "years_experience must be a non-negative number"
            )
        systems = []
        if prior_systems is not None:
            if isinstance(prior_systems, str):
                prior_systems = [prior_systems]
            systems = [_text(s, "prior_systems", limit=200)
                       for s in prior_systems]
        record = {
            "analyst_id": analyst_id,
            "years_experience": years_experience,
            "role": _text(role, "role", limit=200),
            "prior_systems": systems,
            "training": _text(training, "training", required=False),
            "recorded_by": _text(recorded_by or analyst_id,
                                 "recorded_by", limit=200),
            "recorded_at": _timestamp(at, "recorded_at"),
        }
        self._analysts[analyst_id] = record
        return copy.deepcopy(record)

    def record_institutional_approval(self, approval_id: Any, *,
                                      institution: Any, approved_by: Any,
                                      scope: Any, at: Any = None,
                                      valid_until: Any = None) -> dict:
        approval_id = _identifier(approval_id, "approval_id")
        if approval_id in self._institutional_approvals:
            raise ValueError(f"approval {approval_id!r} already recorded")
        record = {
            "approval_id": approval_id,
            "institution": _text(institution, "institution", limit=300),
            "approved_by": _text(approved_by, "approved_by", limit=300),
            "scope": _text(scope, "scope"),
            "approved_at": _timestamp(at, "approved_at"),
            "valid_until": (_timestamp(valid_until, "valid_until")
                            if valid_until is not None else None),
        }
        self._institutional_approvals[approval_id] = record
        self._log("institutional_approval_recorded",
                  actor=record["approved_by"], at=record["approved_at"],
                  detail=approval_id)
        return copy.deepcopy(record)

    def record_participant_consent(self, participant_id: Any, *,
                                   consent_given: Any, method: Any,
                                   at: Any = None,
                                   approval_id: Any = None) -> dict:
        """Record consent (or its refusal) for a pseudonymous id.

        A recorded refusal cannot be overwritten by a later
        "given", and consent already on record cannot be silently
        re-recorded: the only change allowed is withdrawal
        (given -> not given). Every accepted record is kept in the
        consent ``history``; a refused overwrite is logged and
        leaves the existing record untouched.
        """
        participant_id = _identifier(participant_id, "participant_id")
        if not isinstance(consent_given, bool):
            raise ValueError("consent_given must be true or false")
        if approval_id is not None:
            approval_id = _identifier(approval_id, "approval_id")
            if approval_id not in self._institutional_approvals:
                raise ValueError(
                    f"unknown institutional approval {approval_id!r}"
                )
        record = {
            "participant_id": participant_id,
            "consent_given": consent_given,
            "method": _text(method, "method", limit=300),
            "recorded_at": _timestamp(at, "recorded_at"),
            "approval_id": approval_id,
        }
        existing = self._consents.get(participant_id)
        if existing is not None:
            withdrawal = existing["consent_given"] and not consent_given
            if not withdrawal:
                self._log(
                    "participant_consent_overwrite_refused",
                    actor=participant_id, at=record["recorded_at"],
                    detail="existing consent "
                           + ("given" if existing["consent_given"]
                              else "refused")
                           + " cannot be overwritten")
                raise ProtocolGateError(
                    f"consent for participant {participant_id!r} is "
                    "already recorded ("
                    + ("given" if existing["consent_given"]
                       else "refused")
                    + ") and cannot be overwritten; only withdrawal "
                      "of given consent can be recorded",
                    blockers=["consent already recorded"],
                )
            record["history"] = (
                copy.deepcopy(existing.get("history", []))
                + [{k: v for k, v in record.items()}])
        else:
            record["history"] = [dict(record)]
        self._consents[participant_id] = record
        self._log("participant_consent_recorded",
                  actor=participant_id, at=record["recorded_at"],
                  detail="given" if consent_given else "not given")
        return copy.deepcopy(record)

    # -- analyst tasks ----------------------------------------------------------

    def create_analyst_task(self, task_id: Any, *, analyst_id: Any,
                            description: Any,
                            participant_id: Any = None,
                            evaluation_id: Any = None,
                            institutional_approval_id: Any = None,
                            at: Any = None) -> dict:
        task_id = _identifier(task_id, "task_id")
        if task_id in self._tasks:
            raise ValueError(f"task {task_id!r} already exists")
        if evaluation_id is not None:
            self._evaluation(evaluation_id)
            evaluation_id = _identifier(evaluation_id, "evaluation_id")
        if institutional_approval_id is not None:
            institutional_approval_id = _identifier(
                institutional_approval_id, "institutional_approval_id")
            if institutional_approval_id \
                    not in self._institutional_approvals:
                raise ValueError(
                    "unknown institutional approval "
                    f"{institutional_approval_id!r}"
                )
        task = {
            "task_id": task_id,
            "analyst_id": _identifier(analyst_id, "analyst_id"),
            "description": _text(description, "description"),
            "participant_id": (_identifier(participant_id,
                                           "participant_id")
                               if participant_id is not None else None),
            "evaluation_id": evaluation_id,
            "institutional_approval_id": institutional_approval_id,
            "protocol_version": self._version,
            "status": "open",
            "created_at": _timestamp(at, "created_at"),
            "finalised_by": None,
            "finalised_at": None,
        }
        self._tasks[task_id] = task
        return copy.deepcopy(task)

    def _task(self, task_id: Any) -> dict:
        task_id = _identifier(task_id, "task_id")
        try:
            return self._tasks[task_id]
        except KeyError:
            raise ValueError(f"unknown task {task_id!r}") from None

    def attach_institutional_approval(self, task_id: Any,
                                      approval_id: Any) -> dict:
        task = self._task(task_id)
        approval_id = _identifier(approval_id, "approval_id")
        if approval_id not in self._institutional_approvals:
            raise ValueError(
                f"unknown institutional approval {approval_id!r}"
            )
        if task["status"] == "final":
            raise ProtocolGateError(
                "task is already final", blockers=["already final"]
            )
        task["institutional_approval_id"] = approval_id
        return copy.deepcopy(task)

    def task_final_blockers(self, task_id: Any,
                            at: Any = None) -> list[str]:
        """Every reason this task cannot yet be marked final.

        ``at`` is the finalisation time the approval validity is
        checked against (default: now).
        """
        task = self._task(task_id)
        finalising_at = _parse_timestamp(_timestamp(at, "finalised_at"))
        blockers = list(self.final_blockers())
        if task["analyst_id"] not in self._analysts:
            blockers.append(
                f"no analyst experience record for "
                f"{task['analyst_id']!r}"
            )
        approval_id = task["institutional_approval_id"]
        if not approval_id:
            blockers.append("no institutional approval id on the task")
        elif approval_id not in self._institutional_approvals:
            blockers.append(
                f"institutional approval {approval_id!r} is not on "
                "record"
            )
        else:
            approval = self._institutional_approvals[approval_id]
            valid_until = approval.get("valid_until")
            if valid_until is not None and \
                    finalising_at > _parse_timestamp(valid_until):
                blockers.append(
                    f"institutional approval {approval_id!r} expired "
                    f"at {valid_until}; it does not cover "
                    "finalisation"
                )
        participant_id = task["participant_id"]
        if not participant_id:
            blockers.append("no participant linked to the task")
        else:
            consent = self._consents.get(participant_id)
            if consent is None:
                blockers.append(
                    f"no consent recorded for participant "
                    f"{participant_id!r}"
                )
            elif not consent["consent_given"]:
                blockers.append(
                    f"participant {participant_id!r} did not give "
                    "consent"
                )
            elif consent.get("approval_id") and approval_id and \
                    consent["approval_id"] != approval_id:
                blockers.append(
                    f"consent for participant {participant_id!r} was "
                    f"recorded under institutional approval "
                    f"{consent['approval_id']!r}, not the task "
                    f"approval {approval_id!r}"
                )
        return blockers

    def mark_task_final(self, task_id: Any, *, actor: Any,
                        at: Any = None) -> dict:
        """Mark an analyst task final, if every gate passes.

        Refusal names all blockers at once (approval, consent,
        experience, protocol freeze/re-approval) and is logged.
        """
        task = self._task(task_id)
        actor = _text(actor, "actor", limit=200)
        when = _timestamp(at, "finalised_at")
        if task["status"] == "final":
            raise ProtocolGateError(
                "task is already final", blockers=["already final"]
            )
        blockers = self.task_final_blockers(task_id, at=when)
        if blockers:
            self._log("task_final_refused", actor=actor, at=when,
                      detail=f"{task['task_id']}: "
                             + "; ".join(blockers))
            raise ProtocolGateError(
                "task cannot be marked final: " + "; ".join(blockers),
                blockers=blockers,
            )
        task["status"] = "final"
        task["finalised_by"] = actor
        task["finalised_at"] = when
        task["protocol_version"] = self._version
        self._log("task_marked_final", actor=actor, at=when,
                  detail=task["task_id"])
        return copy.deepcopy(task)

    # -- outcome records: failures, negatives, missing data -------------------

    def record_outcome(self, record_id: Any, record_type: Any, *,
                       experiment_ref: Any, description: Any,
                       data_origin: Any, recorded_by: Any,
                       include_in_statistics: bool = True,
                       include_in_export: bool = True,
                       exclusion_reason: Any = None,
                       sensitivity_note: Any = None,
                       at: Any = None) -> dict:
        """Record a failed / incorrect / missing / negative outcome.

        These records are retained by construction. Creating one
        already excluded requires the exclusion reason and a
        sensitivity note up front, same as excluding later.
        """
        record_id = _identifier(record_id, "record_id")
        if record_id in self._outcomes:
            raise ValueError(f"outcome record {record_id!r} already exists")
        if record_type not in OUTCOME_RECORD_TYPES:
            raise ValueError(
                "record_type must be one of "
                + ", ".join(OUTCOME_RECORD_TYPES)
            )
        for flag, field in ((include_in_statistics,
                             "include_in_statistics"),
                            (include_in_export, "include_in_export")):
            if not isinstance(flag, bool):
                raise ValueError(f"{field} must be true or false")
        reason = _text(exclusion_reason, "exclusion_reason",
                       required=False)
        note = _text(sensitivity_note, "sensitivity_note",
                     required=False)
        if not (include_in_statistics and include_in_export):
            if not reason:
                raise ProtocolGateError(
                    "exclusion requires a reason",
                    blockers=["exclusion reason missing"],
                )
            if not note:
                raise ProtocolGateError(
                    "exclusion requires a sensitivity note stating "
                    "how the exclusion could affect the result",
                    blockers=["sensitivity note missing"],
                )
        record = {
            "id": record_id,
            "record_type": record_type,
            "experiment_ref": _identifier(experiment_ref,
                                          "experiment_ref"),
            "description": _text(description, "description"),
            "data_origin": require_protocol_data_origin(data_origin),
            "recorded_by": _text(recorded_by, "recorded_by", limit=200),
            "recorded_at": _timestamp(at, "recorded_at"),
            "include_in_statistics": include_in_statistics,
            "include_in_export": include_in_export,
            "exclusion_reason": reason,
            "sensitivity_note": note,
            "excluded_by": None,
            "excluded_at": None,
            "exclusion_history": [],
            "retained": True,
        }
        if not (include_in_statistics and include_in_export):
            record["exclusion_history"].append({
                "action": "excluded",
                "scope": ("both" if not include_in_statistics
                          and not include_in_export else
                          "statistics" if not include_in_statistics
                          else "export"),
                "reason": reason,
                "sensitivity_note": note,
                "excluded_by": record["recorded_by"],
                "excluded_at": record["recorded_at"],
            })
        self._outcomes[record_id] = record
        self._log("outcome_recorded", actor=record["recorded_by"],
                  at=record["recorded_at"],
                  detail=f"{record_id} ({record_type})")
        return copy.deepcopy(record)

    def _outcome(self, record_id: Any) -> dict:
        record_id = _identifier(record_id, "record_id")
        try:
            return self._outcomes[record_id]
        except KeyError:
            raise ValueError(
                f"unknown outcome record {record_id!r}"
            ) from None

    def exclude_outcome(self, record_id: Any, *, reason: Any,
                        sensitivity_note: Any, excluded_by: Any,
                        scope: str = "statistics",
                        at: Any = None) -> dict:
        """Exclude a record from statistics/export -- never delete it.

        A reason and a sensitivity note are mandatory; the record
        stays in ``outcome_records()`` with its exclusion visible.
        """
        record = self._outcome(record_id)
        if scope not in _EXCLUSION_SCOPES:
            raise ValueError(
                "scope must be one of " + ", ".join(_EXCLUSION_SCOPES)
            )
        reason = _text(reason, "reason")
        note = _text(sensitivity_note, "sensitivity_note")
        if scope in ("statistics", "both"):
            record["include_in_statistics"] = False
        if scope in ("export", "both"):
            record["include_in_export"] = False
        record["exclusion_reason"] = reason
        record["sensitivity_note"] = note
        record["excluded_by"] = _text(excluded_by, "excluded_by",
                                      limit=200)
        record["excluded_at"] = _timestamp(at, "excluded_at")
        record.setdefault("exclusion_history", []).append({
            "action": "excluded",
            "scope": scope,
            "reason": reason,
            "sensitivity_note": note,
            "excluded_by": record["excluded_by"],
            "excluded_at": record["excluded_at"],
        })
        self._log("outcome_excluded", actor=record["excluded_by"],
                  at=record["excluded_at"],
                  detail=f"{record['id']} from {scope}: {reason}")
        return copy.deepcopy(record)

    def reinstate_outcome(self, record_id: Any, *, reason: Any,
                          reinstated_by: Any, at: Any = None) -> dict:
        """Restore inclusion, retaining the exclusion history.

        The current exclusion fields are cleared (the record is
        included again), but every exclusion -- reason, sensitivity
        note, who, when, scope -- and this reinstatement stay in
        ``exclusion_history`` on the record, so exported records
        still show that the outcome was once excluded and why.
        """
        record = self._outcome(record_id)
        reason = _text(reason, "reason")
        actor = _text(reinstated_by, "reinstated_by", limit=200)
        when = _timestamp(at, "reinstated_at")
        record["include_in_statistics"] = True
        record["include_in_export"] = True
        record["exclusion_reason"] = ""
        record["sensitivity_note"] = ""
        record["excluded_by"] = None
        record["excluded_at"] = None
        record.setdefault("exclusion_history", []).append({
            "action": "reinstated",
            "reason": reason,
            "reinstated_by": actor,
            "reinstated_at": when,
        })
        self._log("outcome_reinstated", actor=actor, at=when,
                  detail=f"{record['id']}: {reason}")
        return copy.deepcopy(record)

    def outcome_records(self, record_type: Any = None) -> list[dict]:
        """All outcome records, excluded ones included (retained)."""
        records = list(self._outcomes.values())
        if record_type is not None:
            if record_type not in OUTCOME_RECORD_TYPES:
                raise ValueError(
                    "record_type must be one of "
                    + ", ".join(OUTCOME_RECORD_TYPES)
                )
            records = [r for r in records
                       if r["record_type"] == record_type]
        return copy.deepcopy(records)

    def statistics_outcome_records(self) -> list[dict]:
        return copy.deepcopy(
            [r for r in self._outcomes.values()
             if r["include_in_statistics"]]
        )

    def export_outcome_records(self) -> dict:
        """Export view: included records plus the excluded, accounted."""
        included = [r for r in self._outcomes.values()
                    if r["include_in_export"]]
        excluded = [r for r in self._outcomes.values()
                    if not r["include_in_export"]
                    or not r["include_in_statistics"]]
        return {
            "records": copy.deepcopy(included),
            "excluded": [
                {
                    "id": r["id"],
                    "record_type": r["record_type"],
                    "include_in_statistics":
                        r["include_in_statistics"],
                    "include_in_export": r["include_in_export"],
                    "exclusion_reason": r["exclusion_reason"],
                    "sensitivity_note": r["sensitivity_note"],
                    "exclusion_history": copy.deepcopy(
                        r.get("exclusion_history", [])),
                }
                for r in excluded
            ],
            "retained_count": len(self._outcomes),
        }

    def check_outcome_statistics(self, *, purpose: str = "final",
                                 sensitivity_label: Any = None) -> dict:
        """Stage-separation gate over this protocol's outcome records."""
        return check_statistics_inputs(
            list(self._outcomes.values()), purpose=purpose,
            sensitivity_label=sensitivity_label,
        )

    # -- version registry --------------------------------------------------------

    def register_version(self, kind: str, identifier: Any,
                         version: Any, *, content: Any = None,
                         content_digest: Any = None,
                         recorded_by: Any, at: Any = None) -> dict:
        """Register a version+hash; same name, different hash refuses."""
        record = version_record(
            kind, identifier, version, content=content,
            content_digest=content_digest, recorded_by=recorded_by,
            at=at,
        )
        key = (record["kind"], record["identifier"], record["version"])
        existing = self._versions.get(key)
        if existing is not None:
            if existing["content_hash"] != record["content_hash"]:
                raise ProtocolGateError(
                    f"{kind} {record['identifier']!r} version "
                    f"{record['version']!r} is already registered "
                    "with a different content hash; a changed "
                    "artefact needs a new version",
                    blockers=["version hash conflict"],
                )
            return copy.deepcopy(existing)
        self._versions[key] = record
        self._log("version_registered", actor=record["recorded_by"],
                  at=record["recorded_at"],
                  detail=f"{kind} {record['identifier']} "
                         f"{record['version']}")
        return copy.deepcopy(record)

    def version_records(self, kind: Any = None) -> list[dict]:
        records = list(self._versions.values())
        if kind is not None:
            if kind not in VERSION_KINDS:
                raise ValueError(
                    "kind must be one of " + ", ".join(VERSION_KINDS)
                )
            records = [r for r in records if r["kind"] == kind]
        return copy.deepcopy(records)
