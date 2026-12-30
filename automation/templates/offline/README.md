# Offline package management template

The lab must work with no internet. Process:

1. On an approved preparation computer, download installers only from
   official sources.
2. Record component, version, official source, filename, SHA-256
   checksum and licence in `offline/package-list.csv`.
3. Verify each checksum before transfer.
4. Transfer through the approved process into private lab storage.
   Packages themselves never enter Git (see `.gitignore`).
5. Test installation with external connectivity disconnected before
   the exercise (lab acceptance test T12).

`package-manifest.example.csv` shows the columns for one prepared
batch. All values are placeholders until real packages are prepared.
