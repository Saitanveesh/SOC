# Offline package

The laboratory works with no internet. This folder builds and
verifies the package that is carried in through the approved
process: the repository software plus one slot for each installer
or media file that must come from an official source.

| File | Purpose |
| --- | --- |
| `package-slots.example.json` | Required pilot slots: Proxmox VE, Kali Linux, Wazuh, Suricata, Sysmon, Windows media and approved applications. Not required until used: Python installer, OPNsense, Zeek, Ubuntu image, Windows Server media |
| `build-offline-package.py` | Writes `manifest.json` with SHA-256 checksums; optionally writes a zip |
| `verify-offline-package.py` | Checks a manifest against the files on disk |

## How it works

1. On an approved preparation computer, obtain each installer and
   media file **only from its official source**, under a valid
   licence. Verify each vendor checksum before anything else.
2. Copy `package-slots.example.json` locally and fill in every
   `CONFIGURE` value: official source, file name, SHA-256 checksum
   and the local path of the prepared file. Never commit the filled
   copy, and never commit installers or media.
3. Build the manifest (and a zip, if wanted):

   ```bash
   python3 deployment/offline-package/build-offline-package.py \
       --slots /path/to/filled-slots.json \
       --manifest /path/to/manifest.json \
       --out /path/to/offline-package.zip
   ```

   Repository software files are listed with checksums. A slot is
   `present` only when its file exists and its checksum matches.
   Slots still marked `CONFIGURE` are listed under
   `missing_configure` and the package is **not** ready: the build
   exits non-zero while any required slot is missing. `--dev` is
   the explicit developer opt-out (exit 0, still not lab-ready).

   Filled/private files are never packaged, even inside an included
   folder: filled lab configs (`config/*.json` other than the
   examples), `*.local.*`, token/secret/credential/password files,
   key material, databases, captures and the filled slots copy are
   excluded. `deployment/checksums.sha256` is also excluded: it is
   generated over the whole source checkout and names files the
   package does not carry, so `manifest.json` is the authoritative
   checksum list in the extracted tree.
4. Verify before transfer, and again after unpacking in the
   laboratory:

   ```bash
   # Repository checkout (slots may still be missing in dev mode)
   python3 deployment/offline-package/verify-offline-package.py \
       /path/to/manifest.json --root . --dev

   # Laboratory check: missing CONFIGURE slots fail
   python3 deployment/offline-package/verify-offline-package.py \
       /path/to/manifest.json --root .

   # Unpacked package folder (manifest inside it)
   python3 deployment/offline-package/verify-offline-package.py \
       /path/to/package/manifest.json --root /path/to/package
   ```

   `--dev` turns missing-slot failures into warnings so developers
   can verify the repository part early. Repository checksum
   mismatches always fail. Without `--dev`, a missing or
   unconfigured required slot fails: do not use that package in
   the laboratory. In an unpacked package folder (recognised by
   `--package`, or by `manifest.json`/`slots/` in the root -- not
   by where the manifest copy is stored), present slots must exist
   under the root and any unlisted extra file fails. Structural
   manifest problems (unknown `format_version`, duplicate slot
   ids, `complete`/`missing_configure` disagreeing with the slots,
   wrong `size_bytes`, a present slot with no `package_path`)
   always fail, including with `--dev`.
5. Transfer through the approved process into private laboratory
   storage. Test installation with external connectivity
   disconnected before any exercise.

Both scripts use only the Python standard library and download
nothing. Product keys and licence details never enter the package
manifest or this repository; the administrator activates licences
locally.

**Rebuild after the final code lands.** The manifest lists every
repository software file (`src`, `web`, `config`, `deployment`,
`automation`, `scenarios`, `docs`, `monitoring`, `benchmarks` and
the root documents) with its SHA-256 checksum. Any change after the
build makes the manifest stale and verification fail. The lead
rebuilds the manifest and zip from the final merged tree, verifies
without `--dev`, and only then carries the package into the lab.
See [docs/monday-deployment.md](../../docs/monday-deployment.md).
