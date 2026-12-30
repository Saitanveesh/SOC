"""Approved benign simulation catalogue.

The AI may only ever refer to entries in this fixed catalogue, by ID.
Entries describe labelled synthetic event replays. They contain no
commands, no target addresses and no live actions. Anything else in a
catalogue file is rejected.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

_ENTRY_ID = re.compile(r"^SIM-[0-9]{3}$")
_ENTRY_FIELDS = {"id", "name", "kind", "expected_signal", "live_allowed"}
_TOP_FIELDS = {"version", "mode", "entries", "notes"}


class CatalogueError(Exception):
    def __init__(self, errors: list[str]) -> None:
        self.errors = list(errors)
        super().__init__("; ".join(self.errors))


def validate_catalogue(data: Any) -> list[str]:
    """Return plain-English problems with a catalogue document."""
    if not isinstance(data, dict):
        return ["catalogue: must be one JSON object"]
    errors: list[str] = []
    for key in sorted(set(data) - _TOP_FIELDS):
        errors.append(f"{key}: unknown field (check spelling)")
    if data.get("mode") != "synthetic_only":
        errors.append("mode: must be 'synthetic_only' in this foundation phase")
    entries = data.get("entries")
    if not isinstance(entries, list) or not entries:
        errors.append("entries: must be a non-empty list")
        return errors
    seen: set[str] = set()
    for index, entry in enumerate(entries):
        where = f"entries[{index}]"
        if not isinstance(entry, dict):
            errors.append(f"{where}: must be an object")
            continue
        for key in sorted(set(entry) - _ENTRY_FIELDS):
            errors.append(
                f"{where}.{key}: unknown field; catalogue entries may not "
                "contain commands, targets or extra instructions"
            )
        entry_id = entry.get("id")
        if not isinstance(entry_id, str) or not _ENTRY_ID.match(entry_id):
            errors.append(f"{where}.id: must look like SIM-001")
        elif entry_id in seen:
            errors.append(f"{where}.id: duplicate ID {entry_id}")
        else:
            seen.add(entry_id)
        for field in ("name", "expected_signal"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                errors.append(f"{where}.{field}: must be non-empty text")
        if entry.get("kind") != "synthetic_event_replay":
            errors.append(
                f"{where}.kind: must be 'synthetic_event_replay' in this phase"
            )
        if entry.get("live_allowed") is not False:
            errors.append(
                f"{where}.live_allowed: must be false in this foundation phase"
            )
    return errors


class Catalogue:
    """A validated, read-only simulation catalogue."""

    def __init__(self, data: dict) -> None:
        errors = validate_catalogue(data)
        if errors:
            raise CatalogueError(errors)
        self._entries = {entry["id"]: dict(entry) for entry in data["entries"]}

    def ids(self) -> list[str]:
        return sorted(self._entries)

    def get(self, entry_id: str) -> dict | None:
        entry = self._entries.get(entry_id)
        return dict(entry) if entry is not None else None

    def __contains__(self, entry_id: object) -> bool:
        return entry_id in self._entries


def load_catalogue(path: str | Path) -> Catalogue:
    catalogue_path = Path(path)
    try:
        data = json.loads(catalogue_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise CatalogueError(
            [f"catalogue file not found: {catalogue_path}"]
        ) from None
    except json.JSONDecodeError as exc:
        raise CatalogueError(
            [f"{catalogue_path} is not valid JSON (line {exc.lineno}: {exc.msg})"]
        ) from None
    return Catalogue(data)
