# Request to the internal training web application

Scenario ID: net-http-training-app
Platform: Network
Non-destructive: yes. Every step is harmless and reversible.

## Objective

Show that a normal request to the internal training web application is visible on the network, as a baseline for telling normal traffic from unusual traffic.

## Preconditions

- The laboratory is isolated: no route to the internet or campus
  network, host sharing off, and monitoring healthy.
- Only fictional accounts and synthetic documents are used.
- The blue team can open the dashboard and see recent events.
- The approved training application is running on the training server role, and the instructor gives its internal address or name by role name.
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

1. On the victim, open the approved browser as the fictional user.
2. Open the internal training application address the instructor gave.
3. Open one or two normal training pages. Do not type real credentials; use only the fictional training account if the application asks.
4. Note the pages and the time, then close the browser.

## Expected evidence

Endpoint: Browser process events on the victim in Sysmon/Wazuh; application logs on the training server if the instructor collects them.

Network: HTTP requests from the victim to the training server seen by the passive sensor (Suricata, and Zeek when present), with the training page names.

Missing evidence is a finding, not a failure to hide. Record
exactly what was and was not seen.

## Investigation

Find the HTTP events. Check the source machine, the training server, the pages requested and the times. Compare with the endpoint browser events and confirm they tell the same story.

Write the investigation in the exercise record: what happened,
which evidence proves it, and what remains uncertain.

## Remediation

No change is needed for normal training traffic. In a real case, requests to unknown servers would be reported and the browser history checked with the account owner.

## Retest

Repeat the same page requests and confirm new HTTP events appear.

Record whether detection improved, stayed the same, or got worse.
Keep that separate from whether any weakness was fixed.

## Cleanup/restore

Close the browser and clear its history only if the instructor directs. Restore the training-baseline snapshot if directed.

Confirm monitoring reconnects after any restore and a known
harmless event reaches the dashboard before the next exercise.

## Stop conditions

Stop the exercise at once and tell the instructor if:

- Stop if the address given is external, or if the application asks for real credentials. Neither is part of this exercise.
- Monitoring stops receiving events, or timestamps clearly disagree
  between machines.
- Anything suggests real personal data, a real account, or traffic
  leaving the isolated laboratory.
- The instructor says stop, for any reason.

After stopping, preserve the evidence already collected and restore
the snapshot only when the instructor directs.
