# First purple team exercise

ID: WIN-001

Goal: prove that a full Windows victim, attacker, monitor and blue team work together.

## Before starting

Confirm the approved target, test window, stop conditions, network isolation, healthy monitoring, fictional data and a clean snapshot. Select an instructor-approved training weakness or safe simulation and document its expected signal privately.

## A. Verify visibility

Generate a normal request to the approved training service, if present, and a harmless, labeled Windows test event. Check the network sensor and Wazuh. Visibility alone is not proof of attack detection.

## B. Run the approved exercise

The instructor approves the selected exercise and expected alert. The red team runs only that exercise on the assigned target. The blue team investigates the real alert and compares endpoint and network evidence. Record missing alerts as gaps. Do not fabricate events to pass a live detection test.

## C. Improve and repeat

Review the evidence, approve a fix or protective control, and repeat the same approved exercise. Record whether the weakness was fixed, the detection improved or the risk was reduced by a compensating control. Keep these outcomes separate.

Preserve required evidence privately, restore the victim, and verify monitoring reconnects. Repeat the full exercise three times before acceptance.

See [report template](../reports/exercise-template.md) and [tests](../tests/acceptance.md). A specific weakness and software version have not been selected yet.
