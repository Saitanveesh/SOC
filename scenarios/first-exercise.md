# First purple team exercise

ID: WEB-001

Goal: prove that the attacker, victim, monitor and blue team work together.

## Before starting

Confirm faculty approval, the assigned target, network isolation, monitoring health and a clean victim snapshot. Agree on the test window and stop conditions.

## Part A: Check visibility

The attacker makes a normal request to the training application's approved URL. The monitor should show evidence of the connection. Check the victim or app logs if available.

The administrator generates a harmless, clearly labeled test event on the victim and verifies it reaches Wazuh. A benign request or log event is a visibility test, not proof of attack detection.

## Part B: Approved security exercise

The instructor selects one built-in OWASP Juice Shop training challenge and documents the expected behavior and detection signal privately. Use the designated target only.

The red team performs the approved exercise. The blue team checks for the expected alert and investigates related records. If an alert is missing, record the gap; do not claim the attack was detected.

## Part C: Improve and repeat

The blue team proposes an approved fix or protective control. The instructor validates the change and repeats the same test. Record whether detection improved and whether the security weakness was actually reduced.

Save the results, restore the victim, and confirm the next exercise starts from the same state.

Use the [report template](../reports/exercise-template.md). No live test has been performed yet.
