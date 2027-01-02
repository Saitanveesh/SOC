#!/usr/bin/env python3
"""Verify an offline package against its manifest.

Checks every repository file checksum in the manifest, and every
installer/media slot. A required slot still marked ``CONFIGURE``
(or missing, or with a wrong checksum) is a **failure** for
laboratory use. With ``--dev`` those slot problems are warnings
instead, so developers can verify the repository part before the
official installers and media are prepared. Checksum mismatches
on repository files always fail.

Standard library only. Nothing is downloaded.

Usage:
    python3 verify-offline-package.py MANIFEST [--root DIR] [--dev]
        [--package]

``--root`` is the folder the manifest paths are relative to: the
repository folder, or an unpacked package folder. It defaults to
the current folder. An unpacked package folder is recognised by
``--package``, by ``manifest.json``/``slots/`` inside the root, or
by the manifest living in the root -- never by manifest location
alone, so storing the manifest elsewhere cannot skip the
present-slot presence and extra-file checks. In a package folder,
any file the manifest does not list is a failure. Structural
problems (unknown ``format_version``, duplicate slot ids,
``complete``/``missing_configure`` disagreeing with the slots,
wrong ``size_bytes``) always fail, including with ``--dev``.
Exit code 0 means pass, 1 means fail, 2 means the manifest could
not be read.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path


def digest(path: Path) -> str:
    """SHA-256 of a file, read in chunks."""
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_manifest(manifest: dict, root: str | Path,
                    dev: bool = False,
                    package_root: bool = False,
                    ) -> tuple[list[str], list[str], int]:
    """Return (failures, warnings, files_checked) for a manifest.

    ``package_root`` says ``root`` is an unpacked package folder,
    so a present slot file must exist under it. In a repository
    checkout the slot file lives outside the repository and its
    checksum was already checked when the manifest was built.
    """
    root = Path(root).resolve()
    failures: list[str] = []
    warnings: list[str] = []
    checked = 0
    if not isinstance(manifest, dict):
        return ["Manifest is not a JSON object"], [], 0
    repo_files = manifest.get("repo_files", [])
    slots = manifest.get("slots", [])
    if not isinstance(repo_files, list) or not isinstance(slots, list):
        return ["Manifest repo_files/slots must be lists"], [], 0
    if manifest.get("format_version") != 1:
        failures.append(
            "Manifest format_version "
            f"{manifest.get('format_version')!r} is not supported "
            "(expected 1); rebuild the package.")
    if not repo_files:
        failures.append("Manifest lists no repository files.")
    # Package-folder detection must not depend on where the caller
    # stored the manifest copy.
    package_root = bool(package_root) or (root / "manifest.json").is_file() \
        or (root / "slots").is_dir()

    seen: set[str] = set()
    for entry in repo_files:
        if not isinstance(entry, dict):
            failures.append("Manifest repo_files entry is not an object")
            continue
        relative = entry.get("path", "")
        if not isinstance(relative, str) or not relative:
            failures.append("Manifest entry has no path")
            continue
        if relative in seen:
            failures.append(f"Duplicate path in manifest: {relative}")
            continue
        seen.add(relative)
        target = (root / relative).resolve()
        if Path(relative).is_absolute() or ".." in Path(relative).parts \
                or (root not in target.parents and target != root):
            failures.append(f"Unsafe path in manifest: {relative}")
            continue
        if not target.is_file():
            failures.append(f"MISSING repository file: {relative}")
            continue
        checked += 1
        size = entry.get("size_bytes")
        if not isinstance(size, int) or isinstance(size, bool) \
                or size < 0 or size != target.stat().st_size:
            failures.append(
                f"SIZE MISMATCH: {relative} (manifest size_bytes "
                f"{size!r}, actual {target.stat().st_size})")
        if digest(target) != str(entry.get("sha256", "")).lower():
            failures.append(f"CHECKSUM MISMATCH: {relative}")

    known_statuses = {
        "present", "missing_configure", "missing_checksum",
        "checksum_mismatch", "missing_source", "missing_file",
    }
    seen_slots: set[str] = set()
    expected_missing: list[str] = []
    allowed_package_paths: set[str] = set(seen)
    for slot in slots:
        if not isinstance(slot, dict):
            failures.append("Manifest slot entry is not an object")
            continue
        slot_id = slot.get("slot_id", "unnamed-slot")
        required = bool(slot.get("required", True))
        status = slot.get("status", "missing_configure")
        if not isinstance(slot_id, str) or not slot_id:
            failures.append("Manifest slot has no slot_id")
            continue
        if slot_id in seen_slots:
            failures.append(f"Duplicate slot_id in manifest: {slot_id}")
            continue
        seen_slots.add(slot_id)
        if status not in known_statuses:
            failures.append(
                f"Slot {slot_id} has unknown status {status!r}; "
                "rebuild the package.")
            if required:
                expected_missing.append(slot_id)
            continue
        if required and status != "present":
            expected_missing.append(slot_id)
        if status == "present" and isinstance(
                slot.get("package_path"), str):
            allowed_package_paths.add(slot["package_path"])
        problem = None
        if status != "present":
            problem = (
                f"Slot {slot_id} is not ready ({status}). Supply it "
                "from the official source, fill in filename, "
                "checksum and local path, then rebuild.")
        else:
            package_path = slot.get("package_path")
            expected = str(slot.get("sha256", "")).strip().lower()
            if len(expected) != 64 or any(
                    c not in "0123456789abcdef" for c in expected):
                problem = (
                    f"Slot {slot_id} is present but has no official "
                    "SHA-256 checksum recorded; rebuild with the "
                    "checksum from the official source.")
            elif not package_path:
                problem = (
                    f"Slot {slot_id} is present but has no "
                    "package_path; rebuild the package.")
            else:
                target = None
                if not isinstance(package_path, str) \
                        or Path(package_path).is_absolute() \
                        or ".." in Path(package_path).parts:
                    problem = (
                        f"Slot {slot_id} has an unsafe package_path: "
                        f"{package_path!r}")
                else:
                    target = (root / package_path).resolve()
                    if root not in target.parents:
                        problem = (
                            f"Slot {slot_id} package_path escapes the "
                            f"package root: {package_path}")
                        target = None
                if target is not None and target.is_file():
                    checked += 1
                    if digest(target) != expected:
                        problem = (
                            f"Slot {slot_id} checksum mismatch: "
                            f"{package_path}")
                elif target is not None and package_root:
                    problem = (
                        f"Slot {slot_id} file not found under the "
                        f"package root: {package_path}")
        if problem:
            if required and not dev:
                failures.append(problem)
            else:
                warnings.append(problem)

    missing = manifest.get("missing_configure")
    if not isinstance(missing, list) or not all(
            isinstance(item, str) for item in missing) \
            or sorted(missing) != sorted(expected_missing) \
            or len(missing) != len(set(missing)):
        failures.append(
            "Manifest missing_configure "
            f"{missing!r} does not match the required slots that "
            f"are not present ({expected_missing!r}); rebuild.")
    if manifest.get("complete") is not (not expected_missing):
        failures.append(
            "Manifest complete "
            f"{manifest.get('complete')!r} disagrees with the slot "
            "states; rebuild the package.")

    if package_root and root.is_dir():
        allowed = allowed_package_paths | {"manifest.json"}
        for path in sorted(root.rglob("*")):
            relative = path.relative_to(root)
            if "__pycache__" in relative.parts:
                continue
            if path.is_symlink():
                failures.append(
                    "EXTRA symlink in package (not in manifest): "
                    f"{relative.as_posix()}")
                continue
            if not path.is_file() or path.suffix.lower() in (
                    ".pyc", ".pyo"):
                continue
            if relative.as_posix() not in allowed:
                failures.append(
                    "EXTRA file in package (not in manifest): "
                    f"{relative.as_posix()}")

    return failures, warnings, checked


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify an offline package manifest.")
    parser.add_argument("manifest", help="manifest.json to verify")
    parser.add_argument("--root", default=".",
                        help="repository or unpacked package folder")
    parser.add_argument("--dev", action="store_true",
                        help="missing CONFIGURE slots warn, not fail")
    parser.add_argument("--package", action="store_true",
                        help="root is an unpacked package folder: "
                             "present slots must exist under it and "
                             "unlisted files fail")
    args = parser.parse_args(argv)

    manifest_path = Path(args.manifest)
    try:
        manifest = json.loads(
            manifest_path.read_text(encoding="utf-8"))
    except OSError as exc:
        print(f"ERROR: manifest not found: {manifest_path}",
              file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        print(f"ERROR: cannot read manifest JSON ({exc})",
              file=sys.stderr)
        return 2

    root = Path(args.root).resolve()
    failures, warnings, checked = verify_manifest(
        manifest, root, dev=args.dev,
        package_root=args.package
        or manifest_path.resolve().parent == root)
    for warning in warnings:
        print(f"WARN  {warning}")
    for failure in failures:
        print(f"FAIL  {failure}")
    mode = "development" if args.dev else "laboratory"
    print(f"Checked {checked} file(s) in {mode} mode: "
          f"{len(failures)} failure(s), {len(warnings)} warning(s).")
    if failures:
        print("Verification FAILED. Do not use this package in the "
              "laboratory.")
        return 1
    print("Verification passed"
          + (" (development mode: slots may still be missing)."
             if warnings else "."))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
