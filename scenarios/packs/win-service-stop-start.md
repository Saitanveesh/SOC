# Approved harmless service stopped and started

Scenario ID: win-service-stop-start
Platform: Windows VM
Non-destructive: yes. Every step is harmless and reversible.

## Objective

Show that stopping and starting a Windows service is recorded, using one approved harmless service chosen by the instructor.

## Preconditions

- The laboratory is isolated: no route to the internet or campus
  network, host sharing off, and monitoring healthy.
- Only fictional accounts and synthetic documents are used.
- The blue team can open the dashboard and see recent events.
- The instructor names one harmless service in advance (for example the Print Spooler on this isolated victim, where printing is not needed) and confirms nothing in the exercise depends on it.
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

1. Instructor only: open the Services console on the victim.
2. Stop the approved service. Note the time.
3. Wait about one minute, then start the same service again. Note the time.
4. Confirm the service shows as running before handing over to the blue team.

## Expected evidence

Endpoint: Windows service-control events for the stop and the start, collected by the Wazuh agent, naming the service and the instructor account.

Network: None expected beyond agent traffic, unless the chosen service talks on the network; the instructor picks one that does not.

Missing evidence is a finding, not a failure to hide. Record
exactly what was and was not seen.

## Investigation

Find both events and put them in order. Check who stopped the service and whether it came back. Decide how the investigation would change if the service were the monitoring agent itself.

Write the investigation in the exercise record: what happened,
which evidence proves it, and what remains uncertain.

## Remediation

Start the service again (step 3) and confirm it is running. In a real case, a stopped monitoring service would be restarted by the administrator and the gap in logs recorded honestly.

## Retest

Repeat the stop and start once more and confirm both events appear again.

Record whether detection improved, stayed the same, or got worse.
Keep that separate from whether any weakness was fixed.

## Cleanup/restore

Confirm the service is running and set to its original start type. Restore the training-baseline snapshot if the instructor directs.

Confirm monitoring reconnects after any restore and a known
harmless event reaches the dashboard before the next exercise.

## Stop conditions

Stop the exercise at once and tell the instructor if:

- Stop if the named service is needed by monitoring, logging or the exercise itself, or if it does not restart. Escalate to the instructor instead of trying other services.
- Monitoring stops receiving events, or timestamps clearly disagree
  between machines.
- Anything suggests real personal data, a real account, or traffic
  leaving the isolated laboratory.
- The instructor says stop, for any reason.

After stopping, preserve the evidence already collected and restore
the snapshot only when the instructor directs.
