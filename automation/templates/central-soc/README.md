# Central SOC setup template

`setup-central-soc.example.sh` is the planned setup order for the
monitor role (Wazuh manager/indexer/dashboard plus Suricata) as a
Bash script. It extends the fragments in [../wazuh/](../wazuh/README.md),
[../suricata/](../suricata/README.md) and [../zeek/](../zeek/README.md).

**Do not run it on lab hardware yet.** The hardware survey
([docs/infrastructure.md](../../../docs/infrastructure.md)), monitor
sizing, capture interface and tool versions are still open. The
project lead and faculty approve the filled-in values first.

How it behaves:

- **Dry-run by default.** Without `--apply` it only prints the plan
  and checks what it can see (OS, package manager, capture
  interface presence). It passes `bash -n` syntax checking.
- **No downloads.** Packages come from the local offline repository
  named in the script, prepared by the approved process with
  checksums recorded. See [../offline/](../offline/README.md).
- **Placeholders refuse to apply.** With `--apply`, the script
  stops if any `REPLACE-ME` value is still set, and it requires
  root only in apply mode.
- **No passwords in the script.** The dashboard/indexer admin
  password comes from a local secret store at install time.
- It plans the service account, private data directories
  (`0750`), Wazuh services, Suricata passive capture (detection
  only, no inline blocking in the pilot), Zeek deferred, and the
  internal time source.
- The firewall rule plan is **printed, never executed**, even with
  `--apply`. The real ruleset is approved with the network design
  and traffic matrix first; see
  [docs/diagrams.md](../../../docs/diagrams.md).

First real run happens on a disposable VM clone, in dry-run mode,
before any `--apply`.
