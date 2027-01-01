# Unusual approved program creating a marker file

Scenario ID: win-suspicious-process
Platform: Windows VM
Non-destructive: yes. Every step is harmless and reversible.

## Objective

Show that an unusual-but-harmless program start is recorded: an approved application is opened and creates a clearly named marker file, and the blue team traces which program created it.

## Preconditions

- The laboratory is isolated: no route to the internet or campus
  network, host sharing off, and monitoring healthy.
- Only fictional accounts and synthetic documents are used.
- The blue team can open the dashboard and see recent events.
- Notepad (or the approved text editor named by the instructor) is installed. The training folder `Documents\Training` exists.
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

1. Open the approved text editor from the Start menu, as the fictional user.
2. Type one line: `TRAINING MARKER - harmless exercise file`.
3. Save the file as `Documents\Training\exercise-marker.txt`.
4. Close the editor. Note the time for the blue team.

## Expected evidence

Endpoint: Sysmon process-creation event for the editor, a file-creation event for `exercise-marker.txt`, and the same events in Wazuh with the fictional user name.

Network: Little or none beyond agent traffic to the monitor. A local file creation makes no exercise-network traffic, and that gap is part of the lesson.

Missing evidence is a finding, not a failure to hide. Record
exactly what was and was not seen.

## Investigation

Find the process event, then the file event. Confirm the program is the approved editor, the parent process is the desktop shell, and the file content is the harmless marker line. Decide what would look different if the program were not approved.

Write the investigation in the exercise record: what happened,
which evidence proves it, and what remains uncertain.

## Remediation

Delete the marker file after evidence is recorded. In a real case, an unapproved program would be removed by the administrator and the machine restored from the clean snapshot.

## Retest

Repeat the same steps and confirm the process and file events appear again with the new time.

Record whether detection improved, stayed the same, or got worse.
Keep that separate from whether any weakness was fixed.

## Cleanup/restore

Delete `exercise-marker.txt`, empty it from the Recycle Bin if the instructor directs, and restore the training-baseline snapshot if directed.

Confirm monitoring reconnects after any restore and a known
harmless event reaches the dashboard before the next exercise.

## Stop conditions

Stop the exercise at once and tell the instructor if:

- Stop if any program other than the approved editor would need to run, or if a download or external site is suggested. Neither is part of this exercise.
- Monitoring stops receiving events, or timestamps clearly disagree
  between machines.
- Anything suggests real personal data, a real account, or traffic
  leaving the isolated laboratory.
- The instructor says stop, for any reason.

After stopping, preserve the evidence already collected and restore
the snapshot only when the instructor directs.
