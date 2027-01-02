"""Faculty tools: students, assignments, rubric results and reports.

A faculty member keeps a class list, assigns a non-destructive
exercise pack to a class group or to named students, records rubric
scores after the exercise, and reads class or student reports as
data, Markdown or CSV. Student records can be linked to platform
login accounts with the ``student`` role when a platform object and
a password are supplied; otherwise the record is kept on its own
(for example after a bulk CSV import, before accounts are issued).

Authorization is decided by the caller (the API layer) using the
helper functions here: only ``faculty`` and ``admin`` manage, a
student may view only their own record. This module never checks
who is calling; it only answers the helper questions.

Everything is local and offline, standard library only. All data in
tests and examples is fictional.
"""

from __future__ import annotations

import csv
import io
import json
import re
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MANAGER_ROLES = ("faculty", "admin")

# Default rubric, 100 points in total. Assignments may supply their
# own list of {"criterion": ..., "max_points": ...} instead.
DEFAULT_RUBRIC = (
    {"criterion": "detection", "max_points": 25},
    {"criterion": "investigation", "max_points": 25},
    {"criterion": "remediation", "max_points": 20},
    {"criterion": "report", "max_points": 20},
    {"criterion": "time", "max_points": 10},
)

_USERNAME = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
_MAX_TEXT = 2000

_SCHEMA = """
CREATE TABLE IF NOT EXISTS faculty_students (
    username TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    class_group TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS faculty_assignments (
    assignment_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    exercise_pack_id TEXT NOT NULL,
    class_group TEXT NOT NULL DEFAULT '',
    student_usernames_json TEXT NOT NULL DEFAULT '[]',
    due_at TEXT,
    rubric_json TEXT NOT NULL,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS faculty_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assignment_id TEXT NOT NULL,
    student_username TEXT NOT NULL,
    scores_json TEXT NOT NULL,
    total REAL NOT NULL,
    max_total REAL NOT NULL,
    assessor TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    exercise_id TEXT NOT NULL DEFAULT '',
    recorded_at TEXT NOT NULL,
    UNIQUE (assignment_id, student_username)
);
CREATE INDEX IF NOT EXISTS idx_faculty_results_student
    ON faculty_results (student_username);
CREATE INDEX IF NOT EXISTS idx_faculty_results_assignment
    ON faculty_results (assignment_id);
"""


# -- authorization helpers (enforced by the caller) ---------------------


def can_manage(actor_role: Any) -> bool:
    """True when the role may manage students, assignments, results."""
    return actor_role in MANAGER_ROLES


def can_view_student(
    actor_role: Any, actor_username: Any, student_username: Any
) -> bool:
    """True for faculty/admin, or a student viewing their own record."""
    if can_manage(actor_role):
        return True
    return (
        actor_role == "student"
        and isinstance(actor_username, str)
        and actor_username != ""
        and actor_username == student_username
    )


def can_view_class(actor_role: Any) -> bool:
    """Class-wide reports are for faculty/admin only."""
    return can_manage(actor_role)


# -- small validation helpers --------------------------------------------


def _now_text() -> str:
    return datetime.now(timezone.utc).isoformat()


def _text(value: Any, field: str, *, required: bool = True) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValueError(f"{field} must be text")
    value = value.strip()
    if required and not value:
        raise ValueError(f"{field} must not be empty")
    if len(value) > _MAX_TEXT:
        raise ValueError(f"{field} is too long (over {_MAX_TEXT} characters)")
    return value


def _username(value: Any) -> str:
    value = _text(value, "username")
    if not _USERNAME.match(value):
        raise ValueError(
            "username may use letters, digits, dots, dashes and "
            "underscores (up to 64 characters)"
        )
    return value


def _clean_rubric(rubric: Any) -> list[dict]:
    if rubric is None:
        return [dict(item) for item in DEFAULT_RUBRIC]
    if not isinstance(rubric, (list, tuple)) or not rubric:
        raise ValueError("rubric must be a non-empty list of criteria")
    cleaned: list[dict] = []
    seen: set[str] = set()
    for item in rubric:
        if not isinstance(item, dict):
            raise ValueError(
                "each rubric item must be an object with criterion "
                "and max_points"
            )
        criterion = _text(item.get("criterion"), "criterion")
        if criterion in seen:
            raise ValueError(f"rubric criterion {criterion!r} is repeated")
        seen.add(criterion)
        max_points = item.get("max_points")
        if (
            isinstance(max_points, bool)
            or not isinstance(max_points, (int, float))
            or not 0 < max_points <= 1000
        ):
            raise ValueError(
                f"max_points for {criterion!r} must be a number "
                "above 0 and at most 1000"
            )
        cleaned.append(
            {"criterion": criterion, "max_points": max_points}
        )
    return cleaned


def _clean_due_at(value: Any) -> str | None:
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, str):
        try:
            moment = datetime.fromisoformat(value.strip())
        except ValueError:
            raise ValueError(
                "due_at must be an ISO date or datetime, "
                "for example 2027-02-01 or 2027-02-01T17:00:00+00:00"
            ) from None
    else:
        raise ValueError("due_at must be an ISO date or datetime")
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.isoformat()


def _number(value: Any) -> float:
    return int(value) if float(value).is_integer() else round(float(value), 2)


def _csv_safe(value):
    text = str(value or "")
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


class FacultyService:
    """Students, assignments and rubric results in the local database.

    ``platform`` is optional: when given together with a password,
    :meth:`create_student` also creates the platform login account
    with role ``student``. ``packs_index_path`` points at the
    exercise-pack index used to validate pack ids; by default the
    repository copy at ``scenarios/packs/index.json`` is used when
    it can be read, and any non-empty pack id is accepted when it
    cannot (for example in a copied database without the repo).
    """

    def __init__(
        self,
        db_path: str | Path,
        platform: Any = None,
        packs_index_path: str | Path | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:" and self.db_path.parent != Path(""):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.platform = platform
        if packs_index_path is not None:
            self._packs_index = Path(packs_index_path)
        else:
            self._packs_index = (
                Path(__file__).resolve().parents[2]
                / "scenarios" / "packs" / "index.json"
            )
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout = 5000")
        self._db.executescript(_SCHEMA)
        self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> "FacultyService":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- exercise packs ---------------------------------------------------

    def known_exercise_packs(self) -> list[str]:
        """Pack ids from the index file, or [] when it cannot be read."""
        try:
            data = json.loads(self._packs_index.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        packs = data.get("packs") if isinstance(data, dict) else None
        if not isinstance(packs, list):
            return []
        return [
            pack["scenario_id"]
            for pack in packs
            if isinstance(pack, dict) and pack.get("scenario_id")
        ]

    def _check_pack(self, exercise_pack_id: Any) -> str:
        pack_id = _text(exercise_pack_id, "exercise_pack_id")
        known = self.known_exercise_packs()
        if known and pack_id not in known:
            raise ValueError(
                f"exercise_pack_id {pack_id!r} is not a known exercise "
                f"pack; known packs: {', '.join(known)}"
            )
        return pack_id

    # -- students -----------------------------------------------------------

    @staticmethod
    def _student_record(row: sqlite3.Row) -> dict:
        return {
            "username": row["username"],
            "display_name": row["display_name"],
            "class_group": row["class_group"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _get_student_row(self, username: str) -> sqlite3.Row | None:
        return self._db.execute(
            "SELECT * FROM faculty_students WHERE username = ?", (username,)
        ).fetchone()

    def create_student(
        self,
        username: str,
        display_name: str,
        class_group: str = "",
        *,
        password: str | None = None,
        strong_password: bool = False,
    ) -> dict:
        """Add a student; with platform + password, also the login.

        Without a password the student record is kept on its own and
        ``platform_user_created`` is False, so accounts can be issued
        later. If the platform account already exists with role
        ``student`` it is linked, not recreated.
        """
        username = _username(username)
        display_name = _text(display_name, "display_name")
        class_group = _text(class_group, "class_group", required=False)
        with self._lock:
            if self._get_student_row(username) is not None:
                raise ValueError(f"student {username!r} already exists")
            platform_created = False
            platform_linked = False
            if self.platform is not None:
                existing = {
                    user["username"]: user
                    for user in self.platform.list_users()
                }
                if username in existing:
                    if existing[username]["role"] != "student":
                        raise ValueError(
                            f"platform user {username!r} exists with role "
                            f"{existing[username]['role']!r}, not 'student'"
                        )
                    platform_linked = True
                elif password is not None:
                    self.platform.create_user(
                        username, password, "student",
                        strong_password=strong_password,
                    )
                    platform_created = True
                    platform_linked = True
            now = _now_text()
            with self._db:
                self._db.execute(
                    "INSERT INTO faculty_students (username, display_name, "
                    "class_group, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (username, display_name, class_group, now, now),
                )
            record = self.get_student(username)
            record["platform_user_created"] = platform_created
            record["platform_user_linked"] = platform_linked
            return record

    def get_student(self, username: str) -> dict | None:
        with self._lock:
            row = self._get_student_row(_username(username))
            return self._student_record(row) if row else None

    def list_students(self, class_group: str | None = None) -> list[dict]:
        with self._lock:
            if class_group:
                rows = self._db.execute(
                    "SELECT * FROM faculty_students WHERE class_group = ? "
                    "ORDER BY display_name, username",
                    (class_group,),
                ).fetchall()
            else:
                rows = self._db.execute(
                    "SELECT * FROM faculty_students "
                    "ORDER BY class_group, display_name, username"
                ).fetchall()
            return [self._student_record(row) for row in rows]

    def update_student(self, username: str, fields: dict) -> dict:
        username = _username(username)
        if not isinstance(fields, dict):
            raise ValueError("fields must be an object")
        unknown = set(fields) - {"display_name", "class_group"}
        if unknown:
            raise ValueError(
                "unknown student field(s): " + ", ".join(sorted(unknown)))
        with self._lock:
            row = self._get_student_row(username)
            if row is None:
                raise ValueError(f"student {username!r} does not exist")
            display_name = (
                _text(fields["display_name"], "display_name")
                if "display_name" in fields else row["display_name"]
            )
            class_group = (
                _text(fields["class_group"], "class_group", required=False)
                if "class_group" in fields else row["class_group"]
            )
            with self._db:
                self._db.execute(
                    "UPDATE faculty_students SET display_name = ?, "
                    "class_group = ?, updated_at = ? WHERE username = ?",
                    (display_name, class_group, _now_text(), username),
                )
            return self.get_student(username)

    def delete_student(
        self, username: str, *, delete_platform_user: bool = False
    ) -> bool:
        """Remove a student record and their results.

        The platform login is removed only when asked, so deleting a
        class record cannot silently delete an account.
        """
        username = _username(username)
        with self._lock:
            with self._db:
                self._db.execute(
                    "DELETE FROM faculty_results WHERE student_username = ?",
                    (username,),
                )
                cursor = self._db.execute(
                    "DELETE FROM faculty_students WHERE username = ?",
                    (username,),
                )
            removed = cursor.rowcount > 0
            if removed and delete_platform_user and self.platform is not None:
                self.platform.delete_user(username)
            return removed

    def import_students_csv(self, csv_text: str) -> dict:
        """Bulk-import students from CSV text.

        Expected header: ``username,display_name,class_group``
        (``class_group`` column optional). Existing or repeated
        usernames are skipped, bad rows are reported, and the import
        continues. No platform login accounts are created here;
        records only, until passwords are issued per student.
        """
        if not isinstance(csv_text, str) or not csv_text.strip():
            raise ValueError("csv_text must not be empty")
        reader = csv.DictReader(io.StringIO(csv_text.lstrip("\ufeff")))
        if reader.fieldnames is None:
            raise ValueError("CSV needs a header row")
        headers = [name.strip() for name in reader.fieldnames if name]
        if "username" not in headers or "display_name" not in headers:
            raise ValueError(
                "CSV header must include username and display_name "
                "(class_group is optional)"
            )
        report: dict[str, Any] = {
            "created": [],
            "skipped": [],
            "errors": [],
            "platform_users_created": 0,
        }
        seen: set[str] = set()
        for line, raw in enumerate(reader, start=2):
            row = {
                (key.strip() if key else key): (value or "").strip()
                for key, value in raw.items() if key
            }
            username = row.get("username", "")
            if not username and not row.get("display_name"):
                continue  # blank line
            try:
                username = _username(username)
                display_name = _text(row.get("display_name"), "display_name")
                class_group = _text(
                    row.get("class_group", ""), "class_group", required=False
                )
            except ValueError as exc:
                report["errors"].append(
                    {"row": line, "username": username, "reason": str(exc)}
                )
                continue
            if username in seen:
                report["skipped"].append({
                    "row": line, "username": username,
                    "reason": "duplicate username in the CSV file",
                })
                continue
            seen.add(username)
            with self._lock:
                if self._get_student_row(username) is not None:
                    report["skipped"].append({
                        "row": line, "username": username,
                        "reason": "student already exists",
                    })
                    continue
                now = _now_text()
                with self._db:
                    self._db.execute(
                        "INSERT INTO faculty_students (username, "
                        "display_name, class_group, created_at, updated_at) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (username, display_name, class_group, now, now),
                    )
            report["created"].append(username)
        report["created_count"] = len(report["created"])
        report["skipped_count"] = len(report["skipped"])
        report["error_count"] = len(report["errors"])
        return report

    # -- assignments ---------------------------------------------------------

    @staticmethod
    def _assignment_record(row: sqlite3.Row) -> dict:
        rubric = json.loads(row["rubric_json"])
        return {
            "assignment_id": row["assignment_id"],
            "id": row["assignment_id"],
            "title": row["title"],
            "exercise_pack_id": row["exercise_pack_id"],
            "class_group": row["class_group"],
            "student_usernames": json.loads(row["student_usernames_json"]),
            "due_at": row["due_at"],
            "rubric": rubric,
            "max_total": _number(
                sum(item["max_points"] for item in rubric)
            ),
            "created_by": row["created_by"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _get_assignment_row(self, assignment_id: str) -> sqlite3.Row | None:
        return self._db.execute(
            "SELECT * FROM faculty_assignments WHERE assignment_id = ?",
            (assignment_id,),
        ).fetchone()

    def _clean_students(self, student_usernames: Any) -> list[str]:
        if student_usernames is None:
            return []
        if not isinstance(student_usernames, (list, tuple)):
            raise ValueError("student_usernames must be a list of usernames")
        cleaned: list[str] = []
        for name in student_usernames:
            name = _username(name)
            if name not in cleaned:
                cleaned.append(name)
        unknown = [
            name for name in cleaned if self._get_student_row(name) is None
        ]
        if unknown:
            raise ValueError(
                "unknown student username(s): " + ", ".join(unknown)
            )
        return cleaned

    def create_assignment(
        self,
        title: str,
        exercise_pack_id: str,
        *,
        assignment_id: str | None = None,
        class_group: str = "",
        student_usernames: list[str] | None = None,
        due_at: Any = None,
        rubric: list[dict] | None = None,
        created_by: str = "",
    ) -> dict:
        """Assign an exercise pack to a class group and/or students."""
        title = _text(title, "title")
        assignment_id = _text(
            assignment_id or "", "assignment_id", required=False
        ) or f"ASG-{uuid.uuid4().hex[:10].upper()}"
        class_group = _text(class_group, "class_group", required=False)
        with self._lock:
            pack_id = self._check_pack(exercise_pack_id)
            students = self._clean_students(student_usernames)
            if not class_group and not students:
                raise ValueError(
                    "an assignment needs a class_group, a list of "
                    "student_usernames, or both"
                )
            clean_rubric = _clean_rubric(rubric)
            clean_due = _clean_due_at(due_at)
            now = _now_text()
            try:
                with self._db:
                    self._db.execute(
                        "INSERT INTO faculty_assignments (assignment_id, "
                        "title, exercise_pack_id, class_group, "
                        "student_usernames_json, due_at, rubric_json, "
                        "created_by, created_at, updated_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            assignment_id, title, pack_id, class_group,
                            json.dumps(students), clean_due,
                            json.dumps(clean_rubric),
                            _text(created_by, "created_by", required=False),
                            now, now,
                        ),
                    )
            except sqlite3.IntegrityError:
                raise ValueError(
                    f"assignment {assignment_id!r} already exists"
                ) from None
            return self.get_assignment(assignment_id)

    def get_assignment(self, assignment_id: str) -> dict | None:
        with self._lock:
            row = self._get_assignment_row(
                _text(assignment_id, "assignment_id")
            )
            return self._assignment_record(row) if row else None

    def list_assignments(
        self,
        class_group: str | None = None,
        student_username: str | None = None,
    ) -> list[dict]:
        """Assignments, optionally for one class or one student.

        A student's list covers assignments naming them directly and
        assignments for their class group.
        """
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM faculty_assignments "
                "ORDER BY due_at IS NULL, due_at, created_at, assignment_id"
            ).fetchall()
            records = [self._assignment_record(row) for row in rows]
            if class_group:
                records = [
                    item for item in records
                    if item["class_group"] == class_group
                ]
            if student_username:
                student = self.get_student(student_username)
                group = student["class_group"] if student else None
                records = [
                    item for item in records
                    if student_username in item["student_usernames"]
                    or (group and item["class_group"] == group)
                ]
            return records

    def update_assignment(self, assignment_id: str, fields: dict) -> dict:
        if not isinstance(fields, dict):
            raise ValueError("fields must be an object")
        unknown = set(fields) - {
            "title", "exercise_pack_id", "class_group",
            "student_usernames", "due_at", "rubric"}
        if unknown:
            raise ValueError(
                "unknown assignment field(s): "
                + ", ".join(sorted(unknown)))
        with self._lock:
            current = self.get_assignment(assignment_id)
            if current is None:
                raise ValueError(f"assignment {assignment_id!r} does not exist")
            merged = dict(current)
            for key in (
                "title", "exercise_pack_id", "class_group",
                "student_usernames", "due_at", "rubric",
            ):
                if key in fields:
                    merged[key] = fields[key]
            title = _text(merged["title"], "title")
            pack_id = self._check_pack(merged["exercise_pack_id"])
            class_group = _text(
                merged["class_group"], "class_group", required=False
            )
            students = self._clean_students(merged["student_usernames"])
            if not class_group and not students:
                raise ValueError(
                    "an assignment needs a class_group, a list of "
                    "student_usernames, or both"
                )
            with self._db:
                self._db.execute(
                    "UPDATE faculty_assignments SET title = ?, "
                    "exercise_pack_id = ?, class_group = ?, "
                    "student_usernames_json = ?, due_at = ?, "
                    "rubric_json = ?, updated_at = ? "
                    "WHERE assignment_id = ?",
                    (
                        title, pack_id, class_group, json.dumps(students),
                        _clean_due_at(merged["due_at"]),
                        json.dumps(_clean_rubric(merged["rubric"])),
                        _now_text(), assignment_id,
                    ),
                )
            return self.get_assignment(assignment_id)

    def delete_assignment(self, assignment_id: str) -> bool:
        with self._lock:
            with self._db:
                self._db.execute(
                    "DELETE FROM faculty_results WHERE assignment_id = ?",
                    (assignment_id,),
                )
                cursor = self._db.execute(
                    "DELETE FROM faculty_assignments WHERE assignment_id = ?",
                    (assignment_id,),
                )
            return cursor.rowcount > 0

    def assigned_students(self, assignment_id: str) -> list[dict]:
        """Students an assignment applies to (class group + named)."""
        with self._lock:
            assignment = self.get_assignment(assignment_id)
            if assignment is None:
                raise ValueError(f"assignment {assignment_id!r} does not exist")
            usernames = list(assignment["student_usernames"])
            if assignment["class_group"]:
                for student in self.list_students(assignment["class_group"]):
                    if student["username"] not in usernames:
                        usernames.append(student["username"])
            students = [
                self.get_student(name) for name in usernames
            ]
            return sorted(
                (item for item in students if item),
                key=lambda item: (item["display_name"], item["username"]),
            )

    # -- results -------------------------------------------------------------

    @staticmethod
    def _result_record(row: sqlite3.Row) -> dict:
        total = row["total"]
        max_total = row["max_total"]
        return {
            "result_id": row["id"],
            "assignment_id": row["assignment_id"],
            "student_username": row["student_username"],
            "scores": json.loads(row["scores_json"]),
            "total": _number(total),
            "max_total": _number(max_total),
            "percentage": (
                round(100.0 * total / max_total, 1) if max_total else 0.0
            ),
            "assessor": row["assessor"],
            "notes": row["notes"],
            "exercise_id": row["exercise_id"],
            "recorded_at": row["recorded_at"],
        }

    def record_result(
        self,
        assignment_id: str,
        student_username: str,
        scores: dict,
        *,
        assessor: str = "",
        notes: str = "",
        exercise_id: str = "",
    ) -> dict:
        """Record (or replace) one student's rubric scores.

        Scores are checked against the assignment rubric: unknown
        criteria and scores above the maximum are refused, missing
        criteria count as 0. The student must be assigned.
        """
        student_username = _username(student_username)
        if not isinstance(scores, dict):
            raise ValueError("scores must be an object of criterion to points")
        with self._lock:
            assignment = self.get_assignment(assignment_id)
            if assignment is None:
                raise ValueError(f"assignment {assignment_id!r} does not exist")
            assigned = {
                item["username"]
                for item in self.assigned_students(assignment_id)
            }
            if student_username not in assigned:
                raise ValueError(
                    f"student {student_username!r} is not assigned to "
                    f"assignment {assignment_id!r}"
                )
            rubric = {
                item["criterion"]: item["max_points"]
                for item in assignment["rubric"]
            }
            unknown = [key for key in scores if key not in rubric]
            if unknown:
                raise ValueError(
                    "scores contain criteria not in the rubric: "
                    + ", ".join(sorted(str(key) for key in unknown))
                )
            cleaned: dict[str, float] = {}
            for criterion, max_points in rubric.items():
                value = scores.get(criterion, 0)
                if (
                    isinstance(value, bool)
                    or not isinstance(value, (int, float))
                    or not 0 <= value <= max_points
                ):
                    raise ValueError(
                        f"score for {criterion!r} must be a number "
                        f"from 0 to {max_points}"
                    )
                cleaned[criterion] = _number(value)
            total = sum(cleaned.values())
            max_total = sum(rubric.values())
            now = _now_text()
            with self._db:
                self._db.execute(
                    "INSERT INTO faculty_results (assignment_id, "
                    "student_username, scores_json, total, max_total, "
                    "assessor, notes, exercise_id, recorded_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(assignment_id, student_username) "
                    "DO UPDATE SET scores_json = excluded.scores_json, "
                    "total = excluded.total, "
                    "max_total = excluded.max_total, "
                    "assessor = excluded.assessor, "
                    "notes = excluded.notes, "
                    "exercise_id = excluded.exercise_id, "
                    "recorded_at = excluded.recorded_at",
                    (
                        assignment_id, student_username,
                        json.dumps(cleaned), total, max_total,
                        _text(assessor, "assessor", required=False),
                        _text(notes, "notes", required=False),
                        _text(exercise_id, "exercise_id", required=False),
                        now,
                    ),
                )
            return self.get_result(assignment_id, student_username)

    def get_result(
        self, assignment_id: str, student_username: str
    ) -> dict | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM faculty_results WHERE assignment_id = ? "
                "AND student_username = ?",
                (assignment_id, student_username),
            ).fetchone()
            return self._result_record(row) if row else None

    def list_results(
        self,
        assignment_id: str | None = None,
        student_username: str | None = None,
    ) -> list[dict]:
        clauses: list[str] = []
        params: list[Any] = []
        if assignment_id:
            clauses.append("assignment_id = ?")
            params.append(assignment_id)
        if student_username:
            clauses.append("student_username = ?")
            params.append(student_username)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._db.execute(
                f"SELECT * FROM faculty_results {where} "
                "ORDER BY recorded_at, id",
                params,
            ).fetchall()
            return [self._result_record(row) for row in rows]

    def student_results(self, student_username: str) -> dict:
        """One student's own results and summary; nobody else's data."""
        student_username = _username(student_username)
        with self._lock:
            student = self.get_student(student_username)
            if student is None:
                raise ValueError(f"student {student_username!r} does not exist")
            assignments = {
                item["assignment_id"]: item
                for item in self.list_assignments(
                    student_username=student_username
                )
            }
            results = []
            for result in self.list_results(
                student_username=student_username
            ):
                assignment = assignments.get(result["assignment_id"])
                entry = dict(result)
                entry["title"] = (
                    assignment["title"] if assignment else ""
                )
                entry["exercise_pack_id"] = (
                    assignment["exercise_pack_id"] if assignment else ""
                )
                entry["due_at"] = (
                    assignment["due_at"] if assignment else None
                )
                results.append(entry)
            percentages = [item["percentage"] for item in results]
            return {
                "student": student,
                "results": results,
                "summary": {
                    "assignments_assigned": len(assignments),
                    "assignments_completed": len(results),
                    "completion_rate": (
                        round(len(results) / len(assignments), 3)
                        if assignments else 0.0
                    ),
                    "average_percentage": (
                        round(sum(percentages) / len(percentages), 1)
                        if percentages else None
                    ),
                },
            }

    # -- reports ---------------------------------------------------------------

    def _report_scope(
        self, class_group: str | None, assignment_id: str | None
    ) -> tuple[list[dict], list[dict]]:
        """(students, assignments) covered by a report request."""
        if assignment_id:
            assignment = self.get_assignment(assignment_id)
            if assignment is None:
                raise ValueError(f"assignment {assignment_id!r} does not exist")
            students = self.assigned_students(assignment_id)
            if class_group:
                students = [
                    item for item in students
                    if item["class_group"] == class_group
                ]
            return students, [assignment]
        if class_group:
            students = self.list_students(class_group)
            assignments = self.list_assignments(class_group=class_group)
            # Also include assignments naming these students directly.
            seen = {item["assignment_id"] for item in assignments}
            for student in students:
                for item in self.list_assignments(
                    student_username=student["username"]
                ):
                    if item["assignment_id"] not in seen:
                        seen.add(item["assignment_id"])
                        assignments.append(item)
            return students, assignments
        raise ValueError(
            "a report needs a class_group, an assignment_id, or both"
        )

    def class_report(
        self,
        class_group: str | None = None,
        assignment_id: str | None = None,
        *,
        include_ranking: bool = False,
    ) -> dict:
        """Completion, averages per criterion and per-student summary.

        Scope is one assignment, one class group, or both together.
        Ranking is included only when asked for.
        """
        with self._lock:
            students, assignments = self._report_scope(
                class_group, assignment_id
            )
            student_names = {item["username"] for item in students}
            assignment_ids = {item["assignment_id"] for item in assignments}
            # Expected pairs: who should have a result for what.
            expected: set[tuple[str, str]] = set()
            for assignment in assignments:
                for student in self.assigned_students(
                    assignment["assignment_id"]
                ):
                    if student["username"] in student_names:
                        expected.add(
                            (assignment["assignment_id"], student["username"])
                        )
            results = [
                item for item in self.list_results()
                if item["assignment_id"] in assignment_ids
                and item["student_username"] in student_names
            ]
            criterion_totals: dict[str, dict[str, float]] = {}
            rubric_max: dict[str, float] = {}
            for assignment in assignments:
                for item in assignment["rubric"]:
                    rubric_max[item["criterion"]] = max(
                        rubric_max.get(item["criterion"], 0),
                        item["max_points"],
                    )
            for result in results:
                assignment = next(
                    item for item in assignments
                    if item["assignment_id"] == result["assignment_id"]
                )
                maxima = {
                    item["criterion"]: item["max_points"]
                    for item in assignment["rubric"]
                }
                for criterion, score in result["scores"].items():
                    bucket = criterion_totals.setdefault(
                        criterion,
                        {"score": 0.0, "max": 0.0, "count": 0},
                    )
                    bucket["score"] += score
                    bucket["max"] += maxima.get(criterion, 0)
                    bucket["count"] += 1
            per_criterion = {}
            for criterion in sorted(criterion_totals):
                bucket = criterion_totals[criterion]
                per_criterion[criterion] = {
                    "average": round(bucket["score"] / bucket["count"], 2),
                    "max_points": _number(rubric_max.get(criterion, 0)),
                    "average_percentage": (
                        round(100.0 * bucket["score"] / bucket["max"], 1)
                        if bucket["max"] else 0.0
                    ),
                    "count": int(bucket["count"]),
                }
            per_student = []
            for student in students:
                own = [
                    item for item in results
                    if item["student_username"] == student["username"]
                ]
                own_expected = sum(
                    1 for _, name in expected
                    if name == student["username"]
                )
                percentages = [item["percentage"] for item in own]
                per_student.append({
                    "username": student["username"],
                    "display_name": student["display_name"],
                    "class_group": student["class_group"],
                    "assignments_assigned": own_expected,
                    "assignments_completed": len(own),
                    "average_percentage": (
                        round(sum(percentages) / len(percentages), 1)
                        if percentages else None
                    ),
                })
            percentages = [item["percentage"] for item in results]
            report: dict[str, Any] = {
                "class_group": class_group,
                "assignment_id": assignment_id,
                "students": len(students),
                "assignments": len(assignments),
                "expected_submissions": len(expected),
                "submitted": len(results),
                "completion_rate": (
                    round(len(results) / len(expected), 3)
                    if expected else 0.0
                ),
                "average_percentage": (
                    round(sum(percentages) / len(percentages), 1)
                    if percentages else None
                ),
                "per_criterion": per_criterion,
                "per_student": per_student,
            }
            if include_ranking:
                ranked = sorted(
                    (
                        item for item in per_student
                        if item["average_percentage"] is not None
                    ),
                    key=lambda item: (
                        -item["average_percentage"], item["username"]
                    ),
                )
                report["ranking"] = [
                    {
                        "rank": index + 1,
                        "username": item["username"],
                        "display_name": item["display_name"],
                        "average_percentage": item["average_percentage"],
                    }
                    for index, item in enumerate(ranked)
                ]
            return report

    def performance_report_markdown(
        self,
        class_group: str | None = None,
        assignment_id: str | None = None,
        *,
        include_ranking: bool = False,
    ) -> str:
        """The class report as a short Markdown document."""
        report = self.class_report(
            class_group, assignment_id, include_ranking=include_ranking
        )
        title_bits = []
        if assignment_id:
            assignment = self.get_assignment(assignment_id)
            title_bits.append(
                f"assignment {assignment['title']}" if assignment
                else f"assignment {assignment_id}"
            )
        if class_group:
            title_bits.append(f"class {class_group}")
        lines = [
            f"# Performance report: {' / '.join(title_bits)}",
            "",
            f"- Students: {report['students']}",
            f"- Assignments: {report['assignments']}",
            f"- Submitted: {report['submitted']} of "
            f"{report['expected_submissions']} "
            f"({report['completion_rate'] * 100:.0f}% complete)",
            "- Average score: "
            + (
                f"{report['average_percentage']}%"
                if report["average_percentage"] is not None
                else "no results yet"
            ),
            "",
            "## Average by criterion",
            "",
        ]
        if report["per_criterion"]:
            lines += [
                "| Criterion | Average | Maximum | Average % | Results |",
                "| --- | --- | --- | --- | --- |",
            ]
            for criterion, values in report["per_criterion"].items():
                lines.append(
                    f"| {criterion} | {values['average']} | "
                    f"{values['max_points']} | "
                    f"{values['average_percentage']}% | {values['count']} |"
                )
        else:
            lines.append("No results recorded yet.")
        lines += [
            "",
            "## Students",
            "",
            "| Student | Username | Completed | Assigned | Average % |",
            "| --- | --- | --- | --- | --- |",
        ]
        for item in report["per_student"]:
            average = (
                f"{item['average_percentage']}%"
                if item["average_percentage"] is not None else "-"
            )
            lines.append(
                f"| {item['display_name']} | {item['username']} | "
                f"{item['assignments_completed']} | "
                f"{item['assignments_assigned']} | {average} |"
            )
        if include_ranking and report.get("ranking"):
            lines += ["", "## Ranking", ""]
            for item in report["ranking"]:
                lines.append(
                    f"{item['rank']}. {item['display_name']} "
                    f"({item['username']}) - {item['average_percentage']}%"
                )
        lines.append("")
        return "\n".join(lines)

    def performance_report_csv(
        self,
        class_group: str | None = None,
        assignment_id: str | None = None,
    ) -> str:
        """One CSV row per recorded result, with a column per criterion."""
        with self._lock:
            students, assignments = self._report_scope(
                class_group, assignment_id
            )
            student_by_name = {item["username"]: item for item in students}
            assignment_by_id = {
                item["assignment_id"]: item for item in assignments
            }
            criteria: list[str] = []
            for assignment in assignments:
                for item in assignment["rubric"]:
                    if item["criterion"] not in criteria:
                        criteria.append(item["criterion"])
            results = [
                item for item in self.list_results()
                if item["assignment_id"] in assignment_by_id
                and item["student_username"] in student_by_name
            ]
            output = io.StringIO()
            writer = csv.writer(output, lineterminator="\n")
            writer.writerow([
                "username", "display_name", "class_group",
                "assignment_id", "assignment_title", "exercise_pack_id",
                "total", "max_total", "percentage", "assessor",
                "exercise_id", "recorded_at",
            ] + criteria)
            for result in sorted(
                results,
                key=lambda item: (
                    item["student_username"], item["assignment_id"]
                ),
            ):
                student = student_by_name[result["student_username"]]
                assignment = assignment_by_id[result["assignment_id"]]
                writer.writerow([
                    student["username"], _csv_safe(student["display_name"]),
                    student["class_group"], assignment["assignment_id"],
                    _csv_safe(assignment["title"]), assignment["exercise_pack_id"],
                    result["total"], result["max_total"],
                    result["percentage"], result["assessor"],
                    result["exercise_id"], result["recorded_at"],
                ] + [
                    result["scores"].get(criterion, "")
                    for criterion in criteria
                ])
            return output.getvalue()

    # Friendly alias: the CSV export of the same report.
    export_csv = performance_report_csv
