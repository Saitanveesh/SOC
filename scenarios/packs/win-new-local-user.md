# New local user created and removed by the instructor

Scenario ID: win-new-local-user
Platform: Windows VM
Non-destructive: yes. Every step is harmless and reversible.

## Objective

Show that creating a new local account is recorded and visible to the blue team. Only the instructor creates and removes the account.

## Preconditions

- The laboratory is isolated: no route to the internet or campus
  network, host sharing off, and monitoring healthy.
- Only fictional accounts and synthetic documents are used.
- The blue team can open the dashboard and see recent events.
- The instructor has administrator access to the victim. The blue team knows an account exercise will happen in the window, but not the exact minute if the instructor wants a blind test.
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

1. Instructor only: create a new local user named `training.temp` with a password set at that moment and never written down in the exercise record.
2. Instructor only: sign in once as `training.temp` if directed, then sign out.
3. Blue team: investigate from the dashboard while the account exists.
4. Instructor only: delete the `training.temp` account and its profile when the investigation is finished.

## Expected evidence

Endpoint: Windows account-management events for account creation (and deletion at cleanup), collected by the Wazuh agent, naming `training.temp` and the instructor account that created it.

Network: None expected beyond agent traffic; local account changes make no exercise-network traffic.

Missing evidence is a finding, not a failure to hide. Record
exactly what was and was not seen.

## Investigation

Find the creation event. Check who created the account, when, and whether it was added to any group. Confirm with the instructor that the account was approved before closing the investigation.

Write the investigation in the exercise record: what happened,
which evidence proves it, and what remains uncertain.

## Remediation

The instructor removes the account (step 4). In a real case, an unapproved account would be disabled first, evidence preserved, and the machine restored from the clean snapshot.

## Retest

The instructor repeats creation and removal once more, and the blue team confirms both events appear again.

Record whether detection improved, stayed the same, or got worse.
Keep that separate from whether any weakness was fixed.

## Cleanup/restore

Confirm `training.temp` no longer exists and its profile folder is gone. Restore the training-baseline snapshot if the instructor directs.

Confirm monitoring reconnects after any restore and a known
harmless event reaches the dashboard before the next exercise.

## Stop conditions

Stop the exercise at once and tell the instructor if:

- Stop if account creation would need a real person's name, a shared password, or membership of the administrators group. None of those is part of this exercise.
- Monitoring stops receiving events, or timestamps clearly disagree
  between machines.
- Anything suggests real personal data, a real account, or traffic
  leaving the isolated laboratory.
- The instructor says stop, for any reason.

After stopping, preserve the evidence already collected and restore
the snapshot only when the instructor directs.
