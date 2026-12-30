# Tests

There are two different kinds of tests in this project. Do not mix
them up.

## Automated tests (run anywhere, synthetic data)

```bash
python3 -m unittest discover -s tests -v
```

Standard library only, no installs, works offline. These tests check
the foundation code: configuration validation (valid, invalid,
missing and placeholder files), monitoring record formats and the
mock adapter, synthetic event processing, AI catalogue and output
validation, human approval rules, evaluation metrics, CLI behaviour
and offline compatibility (foundation code imports no network or
shell facilities).

Passing them proves the code behaves as written on made-up data. It
does not prove the lab works, detects anything or is isolated.

## Lab acceptance tests (real lab only, all not run)

[acceptance.md](acceptance.md) lists checks T01-T17 for the physical
pilot: isolation, capture, endpoint events, alert, investigation,
response, retest and recovery. Every check is currently **not
tested**. They need surveyed hardware, faculty approval and recorded
evidence. Automated test results must never be reported as acceptance
results.

AI checks are listed separately in
[ai/evaluation.md](../ai/evaluation.md); the synthetic parts of those
checks are covered by the automated tests above, and the rest remain
not run until a model and a lab trial exist.
