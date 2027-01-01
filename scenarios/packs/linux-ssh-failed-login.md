# SSH failed login to the Linux victim

Scenario ID: linux-ssh-failed-login
Platform: Linux VM
Non-destructive: yes. Every step is harmless and reversible.

## Objective

Show that failed SSH logins for a fictional account are recorded on the Linux victim and visible on the network, using only the laboratory machines.

## Preconditions

- The laboratory is isolated: no route to the internet or campus
  network, host sharing off, and monitoring healthy.
- Only fictional accounts and synthetic documents are used.
- The blue team can open the dashboard and see recent events.
- SSH is enabled on the Ubuntu victim for this exercise by the instructor, the fictional account exists, and the instructor names the source machine by role name. SSH is turned off again at cleanup unless the approved design keeps it on.
- The instructor has approved this pack for this exercise window
  (see Instructor approval below).

## Snapshot

Confirm the `training-baseline` snapshot exists on the target
machine before starting, and that restore has been tested. Record
the snapshot name in the exercise record. If there is no clean
snapshot, do not start.

## Instructor approval

- Instructor name: ______________________
- Signature: ______________________
- Date: ______________________
- Exercise window: ______________________
- Target machine (role name): ______________________

No approval signature means the exercise does not run.

## Steps

1. From the instructor-named laboratory machine, start an SSH connection to the Linux victim as the fictional user, for example `ssh aisha.example@<linux-victim-role-name>`.
2. At the password prompt, type a clearly wrong password. Repeat three to five times in total, exactly as the instructor directs.
3. Stop. Do not try any other account, password or machine.
4. Note the times and the source machine for the blue team.

## Expected evidence

Endpoint: sshd failed-password records on the victim, collected by the Wazuh agent, naming the fictional user and the source machine.

Network: Connection records from the source machine to the victim seen by the passive sensor (Suricata, and Zeek when present). The password itself is never visible on the network.

Missing evidence is a finding, not a failure to hide. Record
exactly what was and was not seen.

## Investigation

Find the failure records and the network connections. Check the account, source, times and whether any login later succeeded. Confirm with the instructor that the activity was approved and from the named machine only.

Write the investigation in the exercise record: what happened,
which evidence proves it, and what remains uncertain.

## Remediation

No account change is needed. In a real case the administrator would confirm with the account owner, consider key-only sign-in, and review which machines may reach SSH at all.

## Retest

Repeat the same failed logins after any tuning and confirm the records and alert appear again.

Record whether detection improved, stayed the same, or got worse.
Keep that separate from whether any weakness was fixed.

## Cleanup/restore

The instructor disables SSH again if it was enabled only for this exercise. Restore the training-baseline snapshot if directed.

Confirm monitoring reconnects after any restore and a known
harmless event reaches the dashboard before the next exercise.

## Stop conditions

Stop the exercise at once and tell the instructor if:

- Stop at once if the target is not the laboratory Linux victim, if a real account is involved, or if logins would come from outside the exercise network.
- Monitoring stops receiving events, or timestamps clearly disagree
  between machines.
- Anything suggests real personal data, a real account, or traffic
  leaving the isolated laboratory.
- The instructor says stop, for any reason.

After stopping, preserve the evidence already collected and restore
the snapshot only when the instructor directs.
