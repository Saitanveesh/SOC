# Linux sudo failure for a fictional account

Scenario ID: linux-sudo-failure
Platform: Linux VM
Non-destructive: yes. Every step is harmless and reversible.

## Objective

Show that a failed sudo attempt by a fictional account is recorded on the Ubuntu victim and raised to the blue team.

## Preconditions

- The laboratory is isolated: no route to the internet or campus
  network, host sharing off, and monitoring healthy.
- Only fictional accounts and synthetic documents are used.
- The blue team can open the dashboard and see recent events.
- The fictional account exists on the Ubuntu victim. The instructor decides whether it may use sudo at all; this exercise only needs the password prompt to fail.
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

1. Sign in to the Ubuntu victim as the fictional user.
2. Open a terminal and run `sudo whoami`.
3. At the password prompt, type a clearly wrong password. Repeat up to three times if prompted, exactly as the instructor directs.
4. Stop. Do not try any other account or password. Note the time.

## Expected evidence

Endpoint: Authentication failure records in the system log (and auditd where configured), collected by the Wazuh agent, naming the fictional user and the sudo command.

Network: Little or none beyond agent traffic to the monitor; the attempt is local to the victim.

Missing evidence is a finding, not a failure to hide. Record
exactly what was and was not seen.

## Investigation

Find the failure records. Check the user, the command, the times and whether any sudo attempt later succeeded. Confirm with the instructor that the activity was approved.

Write the investigation in the exercise record: what happened,
which evidence proves it, and what remains uncertain.

## Remediation

No account change is needed. In a real case the administrator would confirm with the account owner and review whether the account needs sudo at all.

## Retest

Repeat the same failed attempt after any tuning and confirm the records appear again.

Record whether detection improved, stayed the same, or got worse.
Keep that separate from whether any weakness was fixed.

## Cleanup/restore

No files were created. Restore the training-baseline snapshot if the instructor directs.

Confirm monitoring reconnects after any restore and a known
harmless event reaches the dashboard before the next exercise.

## Stop conditions

Stop the exercise at once and tell the instructor if:

- Stop at once if a real account is involved, or if the prompt behaves in a way the instructor did not expect.
- Monitoring stops receiving events, or timestamps clearly disagree
  between machines.
- Anything suggests real personal data, a real account, or traffic
  leaving the isolated laboratory.
- The instructor says stop, for any reason.

After stopping, preserve the evidence already collected and restore
the snapshot only when the instructor directs.
