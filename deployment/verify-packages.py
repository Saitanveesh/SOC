#!/usr/bin/env python3
"""Generate or verify a SHA-256 checksum manifest for the SOC Platform.

Standard library only, works offline. Use it when carrying the repository
into the isolated lab on removable media: generate the manifest on the
source machine, verify it on the lab machine before installing.

Usage:
    python3 deployment/verify-packages.py generate [manifest] [root]
    python3 deployment/verify-packages.py verify   [manifest] [root]

Defaults: manifest = deployment/checksums.sha256, root = repository top.
Manifest lines are "<sha256>  <relative/path>", like sha256sum output.

This list covers the whole source checkout (including tests/), so
it is a source-tree check only: it is deliberately excluded from
the offline package, whose manifest.json is authoritative in the
extracted tree. Filled/private files are never listed.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

SKIP_DIRS = {".git", "__pycache__", ".venv", "node_modules"}
SKIP_SUFFIXES = {".pyc", ".pyo", ".key", ".pem", ".pfx", ".p12",
                 ".db", ".sqlite", ".env"}
_PRIVATE_NAME_PARTS = (
    "token", "secret", "credential", "password", "filled-slots",
    "private-key", "private_key",
)
_PRIVATE_NAMES = {
    "checksums.sha256", "offline-package-manifest.json",
    "package-slots.json", "soc.env", ".env",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
}


def _is_private(relative: Path) -> bool:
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
    if relative.parts and relative.parts[0] == "config" \
            and name.endswith(".json"):
        return True
    return False


def iter_files(root: Path, manifest: Path):
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue  # a link target outside root is not packaged
        relative = path.relative_to(root)
        if any(part in SKIP_DIRS for part in relative.parts):
            continue
        if path.suffix.lower() in SKIP_SUFFIXES \
                or path.resolve() == manifest.resolve():
            continue
        if _is_private(relative):
            continue
        yield path


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def generate(root: Path, manifest: Path) -> int:
    for p in iter_files(root, manifest):
        if "\n" in p.relative_to(root).as_posix():
            print(f"Refusing: file name contains a newline: {p}",
                  file=sys.stderr)
            return 2
    lines = [
        f"{digest(p)}  {p.relative_to(root).as_posix()}"
        for p in iter_files(root, manifest)
    ]
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {len(lines)} checksums to {manifest}")
    return 0


def verify(root: Path, manifest: Path) -> int:
    if not manifest.is_file():
        print(f"Manifest not found: {manifest}", file=sys.stderr)
        return 2
    failures = 0
    checked = 0
    listed = set()
    for line in manifest.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        expected, sep, rel = line.partition("  ")
        rel = rel.strip()
        checked += 1
        if not sep or len(expected.strip()) != 64 or not rel:
            print(f"MALFORMED {line!r}")
            failures += 1
            continue
        target = (root / rel).resolve()
        if root.resolve() not in target.parents:
            print(f"UNSAFE PATH {rel}")
            failures += 1
            continue
        if rel in listed:
            print(f"DUPLICATE {rel}")
            failures += 1
            continue
        listed.add(rel)
        if not target.is_file():
            print(f"MISSING  {rel}")
            failures += 1
        elif digest(target) != expected.strip().lower():
            print(f"MISMATCH {rel}")
            failures += 1
    extra = [p.relative_to(root).as_posix()
             for p in iter_files(root, manifest)
             if p.relative_to(root).as_posix() not in listed]
    for rel in extra:
        # An unlisted file is exactly how a tampered copy hides:
        # it must fail verification, not merely be reported.
        print(f"EXTRA    {rel} (not in manifest)")
        failures += 1
    print(f"Checked {checked} files, {failures} failure(s), "
          f"{len(extra)} extra file(s).")
    return 1 if failures else 0


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] not in ("generate", "verify"):
        print(__doc__)
        return 2
    root = Path(argv[3]).resolve() if len(argv) > 3 else Path(__file__).resolve().parents[1]
    manifest = Path(argv[2]).resolve() if len(argv) > 2 else root / "deployment" / "checksums.sha256"
    return generate(root, manifest) if argv[1] == "generate" else verify(root, manifest)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
