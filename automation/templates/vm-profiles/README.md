# VM profiles (templates)

Planning profiles for the training machines. **Nothing here builds a
machine yet.** The hardware survey comes first, then lead and faculty
approval, then a manual pilot build. Automation repeats a verified
setup; it does not invent one.

| File | Machine |
| --- | --- |
| `windows11.json` | Windows 11 Enterprise victim workstation |
| `ubuntu.json` | Ubuntu victim workstation |
| `windows-server.json` | Windows Server training machine |
| `active-directory.json` | Active Directory lab (fictional domain) |
| `internal-web.json` | Internal web server (training pages only) |
| `internal-dns.json` | Internal DNS server (no external forwarding) |
| `file-server.json` | File server (fictional department shares) |
| `employee-workstation.json` | Employee workstation (fictional users and documents) |
| `autounattend.xml.template` | Windows unattended-install answers |
| `ubuntu-autoinstall-user-data.template` | Ubuntu autoinstall answers |

Each profile records the environment type, edition, purpose, role,
CPU, memory, disk, firmware (UEFI), network segment assignment
(every victim environment sits only on the isolated exercise
segment; internet, campus, management and soc are denied),
dependencies on other environments, planned services, official
media slots, licence note, guest agents (Sysmon + Wazuh agent on
Windows, auditd + Wazuh agent on Ubuntu) with detailed endpoint
agent requirements (installer `CONFIGURE` slots, SHA-256 fields and
a verification step each, including the QEMU guest agent), the
snapshot plan (`clean-install`, then `training-baseline`), the
recovery steps, isolation flags (host sharing off, external
network off), fictional users/groups and document templates where
the environment has people or documents, and the
approved-application placeholders. `src/soc/profiles.py` validates
these files (`validate_environment_definition`,
`validate_victim_environment_catalogue`) and
`victim_environment_catalogue()` returns the whole catalogue for
the server; `tests/test_profiles.py` and
`tests/test_victim_environments.py` cover them. Resource totals in
the catalogue sum every environment; the pilot builds a subset on
three or four machines after the hardware survey.

## Official media and checksum verification

1. Obtain installation media only from the official vendor source,
   under a valid licence. Never use unofficial images.
2. Record the vendor-published SHA-256 checksum, the exact file
   name and the licence type in the private local inventory. Fill
   the `official_media` slots in a **local copy** of the profile;
   the committed profile keeps `CONFIGURE` placeholders.
3. Before installation, compute the checksum of the file you
   actually have and compare it with the vendor value:

   - Windows (PowerShell): `Get-FileHash .\<media-file> -Algorithm SHA256`
   - Linux: `sha256sum <media-file>`

4. If the checksums differ, stop. Do not install from that file.
   Obtain a fresh official copy and check again.
5. The administrator activates the licence locally by the approved
   offline method. Product keys never enter this repository, a
   profile, or an answer file.

The answer-file templates carry `{{PLACEHOLDER}}` values and no
product key and no real password or password hash. Copy, fill in
locally, review, and never commit the filled copy.

## Proxmox template creation (summary)

Exact versions and storage names are confirmed after the hardware
survey. The planned order is:

1. Create a VM with the profile values: CPU, memory, disk, UEFI
   firmware, and one network interface on the exercise segment
   bridge only. No host folder sharing, clipboard sharing or
   drag-and-drop.
2. Attach the verified official media and, if used, the filled
   answer file. Install the operating system.
3. Activate the licence locally. Apply offline updates only from
   the approved offline package.
4. Install the guest agents from the offline package (Sysmon with
   the reviewed configuration and the Wazuh agent on Windows;
   auditd and the Wazuh agent on Ubuntu) and confirm events reach
   the monitor role.
5. Shut down cleanly. Take the `clean-install` snapshot.
6. Set up the fictional workstation (see
   `../workstation/README.md`), then take the `training-baseline`
   snapshot.
7. Convert a copy to a Proxmox template for repeatable clones, or
   keep the snapshots, as the approved design decides. Test that
   restore/clone works before any exercise.
8. Verify isolation: no route to the internet or campus network
   (lab acceptance test), and confirm the monitor sees a known
   harmless event.

Role names only in every record. Real addresses, host names and
licence details stay in the private local inventory.
