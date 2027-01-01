# Internal DNS lookup for a training name

Scenario ID: net-dns-internal
Platform: Network
Non-destructive: yes. Every step is harmless and reversible.

## Objective

Show that a lookup of an internal training name is visible to the network sensor, and practise reading DNS evidence without any external name or server.

## Preconditions

- The laboratory is isolated: no route to the internet or campus
  network, host sharing off, and monitoring healthy.
- Only fictional accounts and synthetic documents are used.
- The blue team can open the dashboard and see recent events.
- The internal DNS service and one training name (a `.example` name served inside the laboratory) are configured, and the instructor confirms the name and the internal server by role name.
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

1. On the victim, open a terminal or PowerShell window as the fictional user.
2. Look up the training name the instructor gave, for example `Resolve-DnsName training.example` on Windows or `nslookup training.example` on Linux.
3. Note the answer and the time. Do not look up any external name.
4. Close the window.

## Expected evidence

Endpoint: Little on the endpoint: possibly a process event for the lookup tool. The main evidence is on the network.

Network: A DNS query from the victim to the internal DNS service and its reply, seen by the passive sensor (Suricata, and Zeek when present) and forwarded to the monitor.

Missing evidence is a finding, not a failure to hide. Record
exactly what was and was not seen.

## Investigation

Find the DNS event. Check the queried name, which machine asked, which internal server answered, and the answer given. Confirm the name is the approved training name and no external server was contacted.

Write the investigation in the exercise record: what happened,
which evidence proves it, and what remains uncertain.

## Remediation

No change is needed. In a real case, lookups of unknown external names would be reported, and the internal DNS configuration checked by the administrator.

## Retest

Repeat the same lookup and confirm a new DNS event appears.

Record whether detection improved, stayed the same, or got worse.
Keep that separate from whether any weakness was fixed.

## Cleanup/restore

No files were created. Nothing to remove; restore the snapshot only if the instructor directs for another reason.

Confirm monitoring reconnects after any restore and a known
harmless event reaches the dashboard before the next exercise.

## Stop conditions

Stop the exercise at once and tell the instructor if:

- Stop if the lookup would go to an external server or a real public name. This exercise uses internal training names only.
- Monitoring stops receiving events, or timestamps clearly disagree
  between machines.
- Anything suggests real personal data, a real account, or traffic
  leaving the isolated laboratory.
- The instructor says stop, for any reason.

After stopping, preserve the evidence already collected and restore
the snapshot only when the instructor directs.
