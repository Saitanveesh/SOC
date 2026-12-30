# OPNsense planning template

OPNsense is proposed, subject to the hardware and network survey. No
importable firewall configuration is provided on purpose: rules must
be designed from the surveyed switch, interfaces and approved traffic
matrix in [network/README.md](../../../network/README.md), then
reviewed by the project lead and faculty before anything is applied.

Planning placeholders to fill in the private local inventory:

| Item | Placeholder |
| --- | --- |
| Exercise interface | `{{EXERCISE_INTERFACE}}` |
| Management interface | `{{MANAGEMENT_INTERFACE}}` |
| Monitor log-delivery path | `{{LOG_DELIVERY_PATH}}` |
| Default policy | Deny; allow only the approved connections table |
| Internet / campus route | None during exercises |
| Administration access | Approved administrators only, management path |

Do not change switch or firewall settings from this document.
