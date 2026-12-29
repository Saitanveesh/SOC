# SOC

A cybersecurity training lab where students learn how attacks are detected, investigated and stopped.

## What we are building

Start with one small lab. It has four roles:

- Attacker: carries out approved security tests.
- Victim: runs an intentionally weak training application.
- Monitor: collects activity and raises alerts.
- Blue team: investigates alerts and fixes problems.

The monitor may run on a separate computer or in a separate virtual machine. No role is tied to a particular computer number.

The first setup must work before we expand to the rest of the lab.

## Start here

1. [Understand the design](docs/architecture.md)
2. [Check what is needed](docs/requirements.md)
3. [Plan the network](network/README.md)
4. [Prepare the pilot](docs/setup.md)
5. [Run the first exercise](scenarios/first-exercise.md)
6. [Check the results](tests/acceptance.md)

## Project folders

| Folder | What it contains |
| --- | --- |
| docs | Design, setup, safety and future plans |
| config | Example settings and role assignments |
| network | Network layout and connection rules |
| attacker | Rules for the testing station |
| victim | Training application and recovery plan |
| monitor | Event collection and alerts |
| blue-team | Investigation and response guide |
| scenarios | Repeatable exercises |
| tests | Checks that prove the lab works |
| automation | Future setup automation |
| offline | Software preparation for the isolated lab |
| reports | Blank exercise report |

## Status

Planning and design only. The software has not been installed or tested on the lab machines.

This is an authorized training environment. Keep it disconnected from the internet and university production networks.
