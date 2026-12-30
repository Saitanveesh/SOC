# Lab settings

Copy lab.example.json to lab.local.json and fill it in on the lab
administrator's computer. The examples have no real addresses.

Role names are fixed; computer names and addresses are not. Give each
instance a unique ID when we eventually expand.

Do not commit the local file. Do not put passwords in either file;
the validator rejects password-like fields anywhere in the file.

## The two example files

| File | Purpose |
| --- | --- |
| `lab.example.json` | Blank template. Empty fields and `null` numbers are placeholders for the hardware survey. |
| `lab.fictional.example.json` | Completely fictional filled-in example (TEST-NET example addresses, all-zero checksum). It shows the shape of a complete file and passes strict checking. Never use its values in a real lab. |

## Check a file before use

```bash
# Blank template: placeholders allowed
PYTHONPATH=src python3 -m soc validate-config --template config/lab.example.json

# Real local file: every field must be filled in correctly
PYTHONPATH=src python3 -m soc validate-config config/lab.local.json
```

The checker lists every problem in plain English: missing or unknown
fields, invalid addresses or subnets, overlapping exercise and
management networks, duplicate role addresses, a malformed media
checksum, unknown monitoring tools, and undersized VM values.

Some safety settings can never be turned on in this phase, in either
mode: external connectivity, AI external API access and AI live
actions must stay `false`; AI mode stays `synthetic_only`; human
approval and the victim snapshot stay required. The `safety` section
records faculty approval and verification state honestly; a file can
be valid while those are still `false`, because valid shape is not
the same as approved or verified.

This is a reference inventory. It does not configure a switch or
deploy any software.
