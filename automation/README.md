# Automation

This folder is for later setup automation.

First build and verify the pilot manually. Then use Ansible and VM templates to repeat the verified setup. The local inventory should provide role assignments and settings.

Automation must not modify other lab computers, remove network isolation, install unapproved software or run security exercises without approval.

MUSE can implement reviewed tasks one at a time. Each task needs an expected result and a way to test or undo the change.

Planning templates with placeholders are in [templates/](templates/README.md). They are marked do-not-apply and contain no deployment code: the Ansible skeleton only accepts fictional example hosts and changes nothing. No automated deployment code is included at this stage.
