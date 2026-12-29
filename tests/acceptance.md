# How we know it works

Run these checks in the real lab. All checks start as not tested.

| ID | Check | Pass condition |
| --- | --- | --- |
| T01 | Role assignment | All four roles are recorded and reachable only as intended |
| T02 | External isolation | No route to internet or university production networks |
| T03 | Access control | Attacker can reach assigned target but not management or analyst services |
| T04 | Network capture | Monitor sees both directions of approved test traffic |
| T05 | Endpoint events | Victim agent is connected and known event is visible |
| T06 | Alert | Approved exercise produces the expected genuine alert |
| T07 | Investigation | Analyst can identify the source, target and supporting evidence |
| T08 | Response | Approved fix or protective control is applied and documented |
| T09 | Retest | The same test verifies the stated improvement |
| T10 | Recovery | Victim restores to clean state and monitoring reconnects |
| T11 | Repeatability | Full exercise works across three consecutive runs |
| T12 | Offline use | Required services operate without external connectivity |
| T13 | Monitoring failure | Missing agent or capture data is noticed and exercise is stopped |
| T14 | Performance | Event delay, storage use and packet loss are recorded under pilot load |

Suggested initial targets: alerts visible within 10 seconds under pilot load, and a baseline victim restored within 5 minutes. These are targets, not verified performance.

For each test record the date, reviewer, result, evidence location and any open problem. A failed or untested safety check blocks live exercises. Scaling requires faculty approval and a passed pilot.
