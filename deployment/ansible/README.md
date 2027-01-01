# Ansible deployment template

Template only. No real hosts, no downloads, nothing is applied to lab
machines until the hardware survey is complete and the lead and faculty
approve the design (see [docs/deployment.md](../../docs/deployment.md)).

Check mode is the default way to run it — it reports what would change
and changes nothing:

```bash
ansible-playbook -i deployment/ansible/inventory.example.ini \
  deployment/ansible/site.yml --check --diff
```

Only after review, with a private inventory kept outside Git, drop
`--check`. The playbook verifies Python 3.11+, creates the data
directory, and prints the remaining manual steps. Installing the
platform itself stays with `deployment/install-linux.sh`, so there is
one install path, not two.
