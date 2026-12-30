# Project scope

Build an isolated cyber range for the college. Students learn how to test a training system, detect an incident, investigate it, fix the weakness or apply a protective control, and repeat the test.

## First delivery

One instance (PTI-01), using three or four suitable computers with four logical roles. Use a full Windows VM as the first victim. The monitor uses Wazuh and Suricata; add Zeek after core visibility works. Use the normal Wazuh dashboard. Do not change the other lab workstations.

The target should resemble an employee computer with approved applications, fictional accounts and synthetic documents. A clean snapshot and verified recovery are required.

## Later delivery

Add a Linux VM, Windows Server and a simulated company network in separate stages. Add an offline AI-assisted security testing and defense track. Make setup repeatable using Ansible. A custom management interface and expansion to up to 50 workstations come only after the reference instance is approved.

Other options are FreeBSD and Android emulation, subject to compatibility, resources and teaching value. macOS is deferred: no Apple hardware is available. Do not use unofficial OS images or circumvent platform licensing.

## Limits

No live internet or campus connections during exercises. No real student data, real malware, uncontrolled tests or attacks outside the assigned target. No autonomous offensive agent with arbitrary tools. AI can suggest approved benign simulations and replay prepared events. Human approval and tested controls govern any state-changing response.

Success means actual evidence of visibility, detection, investigation, improvement, repeatability and recovery. An alert alone is not proof of prevention. A test result is not a general claim that all attacks can be detected.

## Learning outcome

Each contributor should be able to explain network isolation, VM recovery, Windows and Linux logs, IDS alerts, incident response and the limits of AI. The final report should separate individual learning from system acceptance.
