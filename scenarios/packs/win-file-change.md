# Change to a synthetic document

Scenario ID: win-file-change
Platform: Windows VM
Non-destructive: yes. Every step is harmless and reversible.

## Objective

Show that editing a synthetic document in a monitored folder is recorded, and practise telling a normal training edit from an unexpected change.

## Preconditions

- The laboratory is isolated: no route to the internet or campus
  network, host sharing off, and monitoring healthy.
- Only fictional accounts and synthetic documents are used.
- The blue team can open the dashboard and see recent events.
- The synthetic documents are present (see the workstation template) and the monitored folder is confirmed with the instructor.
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

1. Open `Documents\Finance-Examples\monthly-summary-example.md` in the approved editor.
2. Add one line at the end: `Training edit made during the exercise.`
3. Save the file and close the editor. Note the time.
4. Tell the blue team only that a document changed, not which one, if the instructor wants a blind investigation.

## Expected evidence

Endpoint: File-change or file-integrity event for the synthetic document in Wazuh, with the fictional user and time; Sysmon file events may support it.

Network: None expected beyond agent traffic. A local edit makes no network traffic.

Missing evidence is a finding, not a failure to hide. Record
exactly what was and was not seen.

## Investigation

Find the changed file from the events. Open it and confirm the only change is the training line. Check whether other files changed at the same time.

Write the investigation in the exercise record: what happened,
which evidence proves it, and what remains uncertain.

## Remediation

Remove the training line or restore the file from the baseline. In a real case, unexpected changes to finance documents would be reported to the owner and the file restored from a known-good copy.

## Retest

Make the same edit again after any tuning and confirm the change event appears again.

Record whether detection improved, stayed the same, or got worse.
Keep that separate from whether any weakness was fixed.

## Cleanup/restore

Restore the document to its original content, or restore the training-baseline snapshot if the instructor directs.

Confirm monitoring reconnects after any restore and a known
harmless event reaches the dashboard before the next exercise.

## Stop conditions

Stop the exercise at once and tell the instructor if:

- Stop if the only available copy of a document would be lost, or if a real (non-synthetic) document is involved.
- Monitoring stops receiving events, or timestamps clearly disagree
  between machines.
- Anything suggests real personal data, a real account, or traffic
  leaving the isolated laboratory.
- The instructor says stop, for any reason.

After stopping, preserve the evidence already collected and restore
the snapshot only when the instructor directs.
