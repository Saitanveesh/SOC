# Acceptance checks

Run these in the real lab and record evidence. All checks are not tested.

These are lab acceptance tests. They are separate from the automated
tests in this folder (`python3 -m unittest discover -s tests -v`),
which run locally on synthetic data and prove only that the foundation
code behaves as written. Passing automated tests never marks any
check below as passed. See [README.md](README.md).

| ID | Check | Pass condition |
| --- | --- | --- |
| T01 | Role assignment | All roles recorded without fixed PC numbers |
| T02 | External isolation | No route to internet or campus |
| T03 | Access controls | Only approved paths work; management and analyst services protected |
| T04 | Network capture | Both directions of approved exercise traffic observed |
| T05 | Endpoint events | Windows agent and Sysmon events visible |
| T06 | Alert | Approved scenario produces expected genuine alert |
| T07 | Investigation | Blue team identifies source, target and supporting evidence |
| T08 | Response | Approved fix or protective control applied and documented |
| T09 | Retest | Same test validates the stated improvement |
| T10 | Recovery | Clean VM restored and monitoring reconnects |
| T11 | Repeatability | Three consecutive complete exercises |
| T12 | Offline use | Required services operate without external connectivity |
| T13 | Monitoring failure | Missing logs or capture noticed and exercise stopped |
| T14 | Performance | Event delay, storage and packet loss recorded |
| T15 | Victim realism | Approved apps, synthetic users and files present |
| T16 | Guest isolation | Host and management access restricted |
| T17 | Image and licensing | Official media and approved license recorded |
| T18 | Continuous validation | One validation campaign run in the lab; controls/gaps reviewed against reality; phrase-based rules checked against genuine tool wording; blind techniques recorded honestly |
| T19 | Approval-gated autonomous validation | Registered victim + approved pack only; different-admin approval of exact scope; fresh isolation attestation; instructor runs pack steps by hand; evidence hashes reviewed; emergency stop tested before first real run |

| T20 | Red Team workspace | Approved target only; assessment approved by a different instructor; emergency stop ends the assessment; findings recorded with evidence |
| T21 | Blue Team workspace | Genuine incident triaged, investigated with evidence, remediation approved by a different person, retest recorded |
| T22 | Exercise run | One run ID traces authorization, victim preparation, campaign, telemetry, alerts, twin update, investigation, actions, recovery and report |
| T23 | Training | Student sees only own track assignments and evidence; faculty review recorded; detection and response assessment from genuine exercise |
| T24 | Research | Metrics labelled laboratory, reproducible experiment config and dataset hash recorded; synthetic results never mixed in |
| T25 | Startup and health | Startup order followed; health check passes with real services and fails when a service is down |
| T26 | Backup and recovery | Backup taken, manifest verified, restore proven on a spare database before exercises |
| T27 | Credential and licence audit | Unique lab admin, no demo users, official media checksums and licences recorded privately |
| T28 | Offline package and failure stop | Offline package verified without development warnings; disconnecting a service shows disconnected state and stops the exercise |

Initial targets: alert visible within 10 seconds under pilot load; restore within 5 minutes if feasible. These are unverified engineering targets.

Record date, reviewer, result, private evidence reference and open issues. Failed or untested safety checks block exercises. Scaling requires an accepted pilot and faculty approval.

AI evaluation is separate: see [AI checks](../ai/evaluation.md). No AI live trial before the pilot passes and the safety checks and approval are complete.
