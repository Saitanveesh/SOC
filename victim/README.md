# Victim

The victim is a disposable training system. It is intentionally weak so students can learn how to detect and fix security problems.

## First target

An Ubuntu virtual machine running OWASP Juice Shop in Docker is the proposed starting point. Juice Shop is an application made for security training. A web application weakness does not automatically mean the operating system is compromised.

## Preparation

- Use official, approved software and record the selected version.
- Use synthetic data only.
- Keep the container inside the dedicated VM.
- Do not expose the Docker control socket, mount sensitive host files or use privileged containers.
- Set up the Wazuh agent and relevant application logs.
- Record a clean snapshot after the setup is checked.

The victim must not have access to the host management network or the internet.

## Recovery

The administrator stops the exercise, preserves required evidence in private storage, restores the clean snapshot and checks the app and monitoring agent again.

Windows training VMs can be added later when licensing and monitoring are ready.
