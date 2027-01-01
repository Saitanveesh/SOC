#!/usr/bin/env python3
"""Create clearly labelled fictional documents for a workstation.

Standard library only, fully offline, deterministic: the same
template always produces the same files, byte for byte. Every
document says it is fictional training material.

Safety rules:

- Files are written only inside the target folder given on the
  command line. A template path that escapes the target folder
  (for example with ``..``) is refused.
- Existing files are never overwritten unless ``--force`` is given,
  and even then only inside the target folder.

Usage:
    python3 generate-synthetic-documents.py TARGET [--dry-run]
    python3 generate-synthetic-documents.py TARGET --force
    python3 generate-synthetic-documents.py TARGET --template FILE
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

LABEL = "FICTIONAL TRAINING DOCUMENT - invented data, not real."

DEFAULT_FOLDERS = (
    "Documents/Training",
    "Documents/Finance-Examples",
    "Documents/Operations-Examples",
    "Desktop/Training-Shortcuts",
)

DEFAULT_USERS = (
    {"username": "aisha.example", "display_name": "Aisha Example",
     "role": "Finance assistant", "department": "Finance"},
    {"username": "rohan.example", "display_name": "Rohan Example",
     "role": "Support technician", "department": "IT Support"},
    {"username": "meera.example", "display_name": "Meera Example",
     "role": "Team lead", "department": "Operations"},
)


def _welcome_text(user: dict) -> str:
    return (
        f"{LABEL}\n\n"
        f"Welcome, {user.get('display_name', 'Training User')}.\n\n"
        f"Role: {user.get('role', 'Training role')}\n"
        f"Department: {user.get('department', 'Training')}\n\n"
        "This workstation is part of an isolated security training\n"
        "laboratory. Every person, document and number here is\n"
        "invented for training. Never copy real personal or college\n"
        "documents onto this machine.\n"
    )


def planned_documents(template: dict | None = None) -> dict[str, str]:
    """Return {relative path: content} for the synthetic documents."""
    template = template or {}
    folders = template.get("synthetic_document_folders") or list(
        DEFAULT_FOLDERS)
    users = template.get("fictional_users") or [
        dict(user) for user in DEFAULT_USERS]

    documents: dict[str, str] = {}
    documents["Documents/Training/README-TRAINING.txt"] = (
        f"{LABEL}\n\n"
        "Training workstation\n"
        "====================\n\n"
        "All documents in these folders are invented for security\n"
        "training exercises. File names, people, amounts and dates\n"
        "are fictional. If an exercise asks you to open, edit or\n"
        "move a document, use only files from these folders.\n"
    )
    for user in users:
        username = str(user.get("username", "training.user"))
        documents[f"Documents/Training/welcome-{username}.txt"] = (
            _welcome_text(user))
    documents["Documents/Finance-Examples/monthly-summary-example.md"] = (
        f"# Monthly summary (example)\n\n{LABEL}\n\n"
        "| Item | Example amount |\n"
        "| --- | --- |\n"
        "| Office supplies | 1200 |\n"
        "| Training material | 3400 |\n"
        "| Travel (fictional) | 5600 |\n\n"
        "Amounts are invented round numbers for training only.\n"
    )
    documents["Documents/Finance-Examples/invoice-register-example.csv"] = (
        "invoice_id,supplier,amount,status,note\n"
        "INV-EXAMPLE-001,Example Supplies,1200,paid,fictional\n"
        "INV-EXAMPLE-002,Example Printing,3400,pending,fictional\n"
        "INV-EXAMPLE-003,Example Travel,5600,pending,fictional\n"
    )
    documents["Documents/Operations-Examples/weekly-checklist-example.md"] = (
        f"# Weekly checklist (example)\n\n{LABEL}\n\n"
        "- [ ] Check the training calendar\n"
        "- [ ] Review the fictional task list\n"
        "- [ ] File completed example forms\n"
        "- [ ] Report anything unusual to the instructor\n"
    )
    documents["Documents/Operations-Examples/asset-register-example.csv"] = (
        "asset_id,description,location_role,status,note\n"
        "AST-EXAMPLE-001,Training laptop,victim,active,fictional\n"
        "AST-EXAMPLE-002,Training monitor,blue_team,active,fictional\n"
        "AST-EXAMPLE-003,Training switch,monitor,active,fictional\n"
    )
    documents["Desktop/Training-Shortcuts/START-HERE.txt"] = (
        f"{LABEL}\n\n"
        "Start here: open Documents/Training/README-TRAINING.txt.\n"
        "Use only the approved applications installed by the\n"
        "instructor, and only the internal training pages.\n"
    )
    # One labelled placeholder in every template folder, so folders
    # the template adds later still arrive with an explanation.
    for folder in folders:
        marker = f"{folder}/ABOUT-THIS-FOLDER.txt"
        if marker not in documents:
            documents[marker] = (
                f"{LABEL}\n\n"
                "This folder holds invented training documents only.\n"
            )
    return dict(sorted(documents.items()))


def _inside(target: Path, relative: str) -> Path:
    """Resolve a relative path and refuse anything outside target."""
    if Path(relative).is_absolute():
        raise ValueError(
            f"Refusing absolute path outside the target folder: "
            f"{relative}")
    destination = (target / relative).resolve()
    if destination != target and target not in destination.parents:
        raise ValueError(
            f"Refusing to write outside the target folder: {relative}")
    return destination


def generate_documents(target_dir: str | Path,
                       template: dict | None = None,
                       force: bool = False,
                       dry_run: bool = False) -> list[Path]:
    """Write the synthetic documents under ``target_dir``.

    Returns the list of file paths written (or that would be
    written, with ``dry_run``). Raises ``ValueError`` before writing
    anything if a path escapes the target or a file already exists
    without ``force``.
    """
    target = Path(target_dir).resolve()
    documents = planned_documents(template)
    # Check every destination first, so a refusal writes nothing.
    destinations = {relative: _inside(target, relative)
                    for relative in documents}
    if not force:
        existing = [relative for relative, path in destinations.items()
                    if path.exists()]
        if existing:
            raise ValueError(
                "Refusing to overwrite existing files (use --force "
                "to replace them inside the target folder): "
                + ", ".join(sorted(existing)))
    written: list[Path] = []
    for relative in sorted(documents):
        destination = destinations[relative]
        if not dry_run:
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(documents[relative],
                                   encoding="utf-8", newline="\n")
        written.append(destination)
    return written


def load_template(path: str | Path | None) -> dict:
    """Load a workstation template, defaulting to the one beside us."""
    template_path = Path(path) if path else (
        Path(__file__).resolve().parent / "employee-template.json")
    if not template_path.is_file():
        if path:
            raise ValueError(f"Template not found: {template_path}")
        return {}
    return json.loads(template_path.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Create labelled fictional training documents.")
    parser.add_argument("target", help="target folder to write into")
    parser.add_argument("--template", default=None,
                        help="employee-template.json path")
    parser.add_argument("--force", action="store_true",
                        help="overwrite existing files inside target")
    parser.add_argument("--dry-run", action="store_true",
                        help="print the plan and write nothing")
    args = parser.parse_args(argv)
    try:
        template = load_template(args.template)
        written = generate_documents(
            args.target, template=template, force=args.force,
            dry_run=args.dry_run)
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    verb = "Would write" if args.dry_run else "Wrote"
    for path in written:
        print(f"{verb}: {path}")
    print(f"{verb} {len(written)} fictional document(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
