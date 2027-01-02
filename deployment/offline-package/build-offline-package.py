#!/usr/bin/env python3
"""Build the offline package manifest (and optionally a zip).

The laboratory has no internet. This script lists the repository
software files with their SHA-256 checksums, plus one slot for each
installer or media file that an administrator must supply from an
official source (see ``package-slots.example.json``). Slots still
marked ``CONFIGURE`` are reported as missing: the package is not
ready for the laboratory until every required slot is filled and
verified.

Standard library only. Nothing is downloaded.

Usage:
    python3 build-offline-package.py [--repo DIR] [--slots FILE]
        [--manifest FILE] [--out PACKAGE.zip] [--dev]

Defaults: the repository two folders above this script, the slots
file beside this script, and ``offline-package-manifest.json`` in
the current folder.

Exit code is non-zero while any required slot is still missing, so
an incomplete package cannot pass a scripted build step by accident.
``--dev`` is the explicit developer opt-out (mirroring the verify
script): the manifest/zip are still written, but the package is not
ready for the laboratory.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
import zipfile
from pathlib import Path

# Repository software carried into the laboratory. Real installers
# and media are never committed; they arrive through the slots.
INCLUDE_DIRS = (
    "src", "web", "config", "deployment", "automation",
    "scenarios", "docs", "monitoring", "benchmarks",
)
INCLUDE_FILES = (
    "README.md", "AGENTS.md", "CONTRIBUTING.md", "pyproject.toml",
)
SKIP_DIRS = {".git", "__pycache__", ".venv", "node_modules"}
SKIP_SUFFIXES = {".pyc", ".pyo", ".iso", ".qcow2", ".vmdk", ".zip",
                 # Never package secrets or live data that happen to
                 # sit in an included folder.
                 ".key", ".pem", ".db", ".sqlite", ".env",
                 ".pfx", ".p12", ".pcap", ".pcapng", ".evtx",
                 ".tar", ".gz"}
# Filled-in/private file names that must never be packaged, wherever
# they sit in an included folder. Example/template files are exempt.
_PRIVATE_NAME_PARTS = (
    "token", "secret", "credential", "password", "filled-slots",
    "private-key", "private_key",
)
_PRIVATE_NAMES = {
    # Generated on the source tree over the whole checkout, so it
    # names files (tests/, ...) the package does not carry; carrying
    # it would make verify-install/doctor fail in the extracted
    # tree. The offline manifest.json is authoritative there.
    "checksums.sha256",
    "offline-package-manifest.json", "manifest.json",
    "package-slots.json",  # filled copy; only .example is packaged
    "soc.env", ".env",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
}


def _is_private(relative: Path) -> bool:
    """True for filled/private/generated files, never packaged."""
    name = relative.name.lower()
    if ".example." in name or name.endswith(".example"):
        return False
    if name in _PRIVATE_NAMES or name.startswith(
            (".env.", "id_rsa", "id_ed25519", "id_ecdsa")):
        return True
    if ".local." in name or name.endswith(".local"):
        return True
    if any(part in name for part in _PRIVATE_NAME_PARTS):
        return True
    if ".db-" in name or name.endswith(("-wal", "-shm", "-journal")) \
            and ".db" in name:
        return True
    if name.endswith(".log") and not name.endswith(".synthetic.log"):
        return True
    # A non-example JSON file in config/ is a filled lab config.
    if relative.parts and relative.parts[0] == "config" \
            and name.endswith(".json"):
        return True
    return False


def digest(path: Path) -> str:
    """SHA-256 of a file, read in chunks."""
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


_SLOT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")


def _is_configure(value: object) -> bool:
    return isinstance(value, str) and value.strip() == "CONFIGURE"


def iter_repo_files(repo: Path, exclude: set[Path] | None = None):
    """Yield repository software files, sorted, skipping junk."""
    exclude = {path.resolve() for path in (exclude or set())}
    candidates: list[Path] = []
    for name in INCLUDE_FILES:
        path = repo / name
        if path.is_file():
            candidates.append(path)
    for name in INCLUDE_DIRS:
        folder = repo / name
        if folder.is_dir():
            candidates.extend(
                path for path in folder.rglob("*") if path.is_file())
    for path in sorted(set(candidates)):
        if path.is_symlink():
            continue  # never package a link target outside the repo
        relative = path.relative_to(repo)
        if any(part in SKIP_DIRS for part in relative.parts):
            continue
        if path.suffix.lower() in SKIP_SUFFIXES:
            continue
        if _is_private(relative):
            continue
        if path.resolve() in exclude:
            continue
        yield path


def load_slots(slots_path: Path) -> list[dict]:
    """Load the slot list from a package-slots JSON file."""
    data = json.loads(slots_path.read_text(encoding="utf-8"))
    slots = data.get("slots") if isinstance(data, dict) else data
    if not isinstance(slots, list) or not slots:
        raise ValueError(
            f"{slots_path.name} must contain a non-empty slots list.")
    return slots


def build_manifest(repo: str | Path,
                   slots_path: str | Path | None = None,
                   exclude: set[Path] | None = None) -> dict:
    """Build the manifest dict for a repository and its slots.

    A slot counts as present only when its ``local_path`` is filled
    in (not ``CONFIGURE``), the file exists, and its checksum
    matches the slot ``sha256`` when that is filled in. Relative
    ``local_path`` values are read from the repository folder.
    """
    repo = Path(repo).resolve()
    if slots_path is None:
        slots_path = Path(__file__).resolve().parent / (
            "package-slots.example.json")
    slots_path = Path(slots_path)

    repo_files = [
        {
            "path": path.relative_to(repo).as_posix(),
            "sha256": digest(path),
            "size_bytes": path.stat().st_size,
        }
        for path in iter_repo_files(repo, exclude=exclude)
    ]

    slot_records: list[dict] = []
    missing: list[str] = []
    seen_slot_ids: set[str] = set()
    for slot in load_slots(slots_path):
        if not isinstance(slot, dict):
            raise ValueError("each package slot must be a JSON object")
        slot_id = str(slot.get("slot_id", "unnamed-slot"))
        if slot_id in seen_slot_ids:
            raise ValueError(f"duplicate slot_id {slot_id!r}")
        seen_slot_ids.add(slot_id)
        if not _SLOT_ID.match(slot_id) or ".." in slot_id:
            # slot_id becomes a path inside the zip; anything else
            # is a zip-slip waiting for the extraction tool.
            raise ValueError(f"unsafe slot_id {slot_id!r}")
        record = {
            "slot_id": slot_id,
            "name": slot.get("name", slot_id),
            "required": bool(slot.get("required", True)),
            "filename": slot.get("filename", "CONFIGURE"),
            "sha256": slot.get("sha256", "CONFIGURE"),
            "source": slot.get("source", "CONFIGURE"),
            "status": "missing_configure",
            "package_path": None,
        }
        local_path = slot.get("local_path", "CONFIGURE")
        if not _is_configure(local_path) and isinstance(local_path, str):
            candidate = Path(local_path)
            if not candidate.is_absolute():
                candidate = repo / candidate
            if candidate.is_file():
                actual = digest(candidate)
                expected = slot.get("sha256", "CONFIGURE")
                # Present means verified against the checksum from
                # the official source. Hashing whatever file is
                # there and recording that hash would attest to
                # itself, so a CONFIGURE checksum/source is missing.
                if not (isinstance(expected, str)
                        and _SHA256.match(expected.strip())):
                    record["status"] = "missing_checksum"
                elif actual != expected.strip().lower():
                    record["status"] = "checksum_mismatch"
                elif _is_configure(slot.get("source", "CONFIGURE")):
                    record["status"] = "missing_source"
                else:
                    record["status"] = "present"
                    record["sha256"] = actual
                    record["filename"] = candidate.name
                    record["package_path"] = (
                        f"slots/{slot_id}/{candidate.name}")
                    record["local_path"] = str(candidate)
            else:
                record["status"] = "missing_file"
        if record["status"] != "present" and record["required"]:
            missing.append(slot_id)
        slot_records.append(record)

    return {
        "format_version": 1,
        "description": (
            "Offline package manifest. Repository files are listed "
            "with checksums. Installer and media slots marked "
            "CONFIGURE are missing and must be supplied from "
            "official sources before laboratory use."),
        "repo_files": repo_files,
        "slots": slot_records,
        "missing_configure": missing,
        "complete": not missing,
    }


def create_zip(repo: str | Path, manifest: dict,
               out_path: str | Path) -> Path:
    """Write a deterministic zip of repo files, slots and manifest.

    The manifest inside the zip drops local machine paths. Present
    slot files are stored under ``slots/<slot_id>/<filename>``.
    """
    repo = Path(repo).resolve()
    out_path = Path(out_path)
    public = json.loads(json.dumps(manifest))
    for slot in public["slots"]:
        slot.pop("local_path", None)
    fixed_time = (1980, 1, 1, 0, 0, 0)
    def add_file(archive, arcname: str, source: Path) -> None:
        # Stream: slot files are installers/media (gigabytes);
        # read_bytes() would hold each whole file in memory.
        info = zipfile.ZipInfo(arcname, date_time=fixed_time)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.file_size = source.stat().st_size
        with source.open("rb") as handle, \
                archive.open(info, "w", force_zip64=True) as dest:
            shutil.copyfileobj(handle, dest, 1024 * 1024)

    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as archive:
        for entry in manifest["repo_files"]:
            add_file(archive, entry["path"], repo / entry["path"])
        for slot in manifest["slots"]:
            if slot["status"] == "present" and slot.get("local_path"):
                add_file(archive, slot["package_path"],
                         Path(slot["local_path"]))
        info = zipfile.ZipInfo("manifest.json", date_time=fixed_time)
        info.compress_type = zipfile.ZIP_DEFLATED
        archive.writestr(
            info, json.dumps(public, indent=2, sort_keys=True) + "\n")
    return out_path


def main(argv: list[str] | None = None) -> int:
    here = Path(__file__).resolve()
    parser = argparse.ArgumentParser(
        description="Build the offline package manifest.")
    parser.add_argument("--repo", default=str(here.parents[2]),
                        help="repository folder")
    parser.add_argument("--slots", default=str(
        here.parent / "package-slots.example.json"),
        help="package slots JSON file")
    parser.add_argument("--manifest",
                        default="offline-package-manifest.json",
                        help="where to write manifest.json")
    parser.add_argument("--out", default=None,
                        help="also write a package zip to this path")
    parser.add_argument("--dev", action="store_true",
                        help="exit 0 even while required CONFIGURE "
                             "slots are missing (developer build; "
                             "not ready for the laboratory)")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    manifest_path = Path(args.manifest)
    exclude = {manifest_path}
    if args.out:
        exclude.add(Path(args.out))
    try:
        manifest = build_manifest(repo, args.slots, exclude=exclude)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    public = json.loads(json.dumps(manifest))
    for slot in public["slots"]:
        slot.pop("local_path", None)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        json.dumps(public, indent=2, sort_keys=True) + "\n",
        encoding="utf-8")
    print(f"Wrote {manifest_path}: "
          f"{len(manifest['repo_files'])} repository file(s), "
          f"{len(manifest['slots'])} slot(s).")
    if args.out:
        try:
            create_zip(repo, manifest, args.out)
        except OSError as exc:
            Path(args.out).unlink(missing_ok=True)
            print(f"ERROR: writing package zip failed: {exc}",
                  file=sys.stderr)
            return 2
        print(f"Wrote package zip: {args.out}")
    if manifest["missing_configure"]:
        print("Missing CONFIGURE slot(s), package NOT ready for the "
              "laboratory: "
              + ", ".join(manifest["missing_configure"]))
        if not args.dev:
            print("Build FAILED (incomplete package). Use --dev only "
                  "for a developer build.", file=sys.stderr)
            return 1
        print("Development build (--dev): incomplete package.")
    else:
        print("All required slots present. Verify before transfer.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
