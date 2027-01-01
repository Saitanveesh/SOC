# Windows failed logons for a fictional account

Scenario ID: win-failed-logon
Platform: Windows VM
Non-destructive: yes. Every step is harmless and reversible.

## Objective

Show that repeated failed logons for one fictional account are recorded on the Windows victim and raised to the blue team, and practise investigating them.

## Preconditions

- The laboratory is isolated: no route to the internet or campus
  network, host sharing off, and monitoring healthy.
- Only fictional accounts and synthetic documents are used.
- The blue team can open the dashboard and see recent events.
- The fictional account `aisha.example` exists on the victim and its correct password is known to the instructor only.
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

1. At the victim logon screen, select the fictional account `aisha.example`.
2. Type a clearly wrong password and press Enter. Repeat this three to five times, slowly, exactly as the instructor directs.
3. Stop. Do not try any other account and do not guess further passwords.
4. Note the time of the first and last attempt for the blue team.

## Expected evidence

Endpoint: Windows Security logon-failure events for the fictional account, collected by the Wazuh agent; Sysmon is not expected to add much here.

Network: Little or none: logons are local to the victim. The sensor may see only agent traffic to the monitor. Say so plainly if asked.

Missing evidence is a finding, not a failure to hide. Record
exactly what was and was not seen.

## Investigation

Find the failure events in the dashboard. Check the account name, the times, how many failures there were, and whether any successful logon followed. Ask the instructor whether the activity was approved before calling it an incident.

Write the investigation in the exercise record: what happened,
which evidence proves it, and what remains uncertain.

## Remediation

No account change is needed for this exercise. In a real case the response would be to confirm with the account owner, check for a successful logon, and only then consider a password change by the administrator.

## Retest

Repeat the same three to five wrong-password attempts after any detection tuning and confirm the events and alert appear again.

Record whether detection improved, stayed the same, or got worse.
Keep that separate from whether any weakness was fixed.

## Cleanup/restore

No files were created. Confirm the fictional account still logs on with the correct password (instructor only), then restore the training-baseline snapshot if the instructor directs.

Confirm monitoring reconnects after any restore and a known
harmless event reaches the dashboard before the next exercise.

## Stop conditions

Stop the exercise at once and tell the instructor if:

- Stop at once if the account locks in a way the instructor did not expect, or if any real account is involved.
- Monitoring stops receiving events, or timestamps clearly disagree
  between machines.
- Anything suggests real personal data, a real account, or traffic
  leaving the isolated laboratory.
- The instructor says stop, for any reason.

After stopping, preserve the evidence already collected and restore
the snapshot only when the instructor directs.
