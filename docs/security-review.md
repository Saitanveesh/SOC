# Security and code review

Review date: 2027-01-01. Scope: the whole platform before first
laboratory deployment. Method: code reading of every module,
targeted tests for each finding, full automated suite.

## Findings fixed

| Area | Finding | Fix |
| --- | --- | --- |
| Mode separation | Demo data, mock adapters and synthetic records could be presented in a lab context | Laboratory mode is fail-closed: demo seed and demo credentials refused, mocks never substituted, synthetic records rejected, unavailable tools reported down |
| Credentials | Known demo passwords could survive into lab use | Lab startup detects demo credentials and refuses; unique admin with strong password policy required; demo user deletion supported |
| Management access | Non-loopback bind was only a warning in docs | Lab mode refuses non-loopback bind unless remote management is explicitly allowed and isolation is attested |
| Login | No throttling on failed logins | 10 failures per username in 5 minutes returns HTTP 429; failures audited |
| Audit access | Audit log was readable by viewer role | Audit endpoint now requires admin |
| Settings | Any setting key could be written, including secret-like keys and demo flags | Allowlist of setting keys; secret-like keys rejected; demo data cannot be enabled in laboratory mode |
| Backup/restore paths | API accepted arbitrary filesystem paths | API backup/restore restricted to a `backups/` folder beside the database, `.db` names only |
| Model endpoint | AI model endpoint could be supplied per request | In laboratory mode the endpoint comes only from admin settings; client still refuses non-local/non-private hosts |
| SSRF | New Proxmox/Wazuh clients could be pointed anywhere | HTTPS only; host must be loopback, private, `.local`/`.lan`/`.internal`, or explicitly allowlisted |
| TLS | Risk of silently unverified infrastructure connections | TLS verification on by default with optional CA bundle; insecure mode refused in laboratory mode |
| Secrets | Tokens/passwords could leak into config, DB, logs or errors | Secrets only from environment/secret file; config rejects secret values; errors and audit entries are sanitized; tokens never in repr |
| VM operations | State-changing VM actions ran directly against a mock | Laboratory mode routes them through admin approval (approver is not the requester) to the real Proxmox API, or returns unavailable |
| Request handling | Invalid/oversized Content-Length could crash or exhaust the handler | Length validated before reading; 1 MB cap enforced with HTTP 413 |
| Ingestion | Log files are untrusted input | Size/line guards, malformed lines rejected with reasons, embedded instruction text stored inert, XML entities refused, dedupe by fingerprint |
| SQL | Injection through stored text or filters | Parameterized queries only; SQL-shaped summaries tested inert |
| XSS | API data rendered in the console | Every API value passes through `escapeHtml` before `innerHTML` |
| Path traversal | Static files and restore paths | Static whitelist with resolved-path check; backup names reduced to basename in the backups folder |
| Sessions | Token storage and cookie flags | Only SHA-256 of the token stored, 12-hour expiry, HttpOnly + SameSite=Strict cookie |
| Passwords | Storage and timing | Salted PBKDF2-HMAC 200k iterations; unknown users hash anyway; constant-time compare |

## Checked and already sound

- Role-based access on every mutating endpoint (viewer read-only,
  analyst mutate, admin users/settings/backup/audit/approvals).
- Approval workflows enforce approver is not the requester for
  defensive responses and Proxmox operations.
- Instance/exercise separation in exercise aggregates and reports.
- Offline boundary: no socket/urllib/subprocess/eval/exec in
  platform code; HTTP client code is limited to the local model,
  Proxmox and Wazuh clients with host guards.
- Configuration validation rejects password-like fields, wrong
  subnets, overlapping networks and unsafe safety flags.

## Remaining risks and limits

- Console TLS is now supported (lab CA script in deployment/);
  laboratory mode on a non-loopback address refuses plain HTTP.
  Loopback-only access without TLS is the documented exception.
  Certificate distribution to instructor browsers is a lab task.
- MFA (TOTP + hashed recovery codes) is available; enrolment is
  required when security.mfa_required_roles is configured, and a
  confirmed enrolment always requires a code. TOTP secrets live in
  the local database, protected by file permissions (0600) and host
  security. A code can be replayed inside its short validity
  window; this is accepted for the isolated lab and recorded here.
- Sessions have idle (30 min) and absolute (12 h) timeouts,
  revocation and listing; the cookie gains Secure under TLS.
- Authorization matrix tests cover admin/analyst/viewer/faculty/
  student against mutating endpoints, including student isolation.
- No password complexity policy in development mode (laboratory
  mode enforces one).
- Login throttling is per-process and per-username; a distributed
  attempt is out of scope for an isolated lab.
- Real Proxmox/Wazuh behaviour is tested against fake transports,
  not real lab hardware. Token privileges, CA certificates and
  API version differences must be verified in the lab.
- Ingestion trusts local log file paths from the private lab
  config; protect that file and the log directories with OS
  permissions.
- The AI model, when configured, is a local service; its output
  is validated and evidence-checked, and the core works without
  it. It has no path to privileged controls.
- Physical isolation, mirror capture and snapshot restore cannot
  be proven by software; they are attested and acceptance-tested
  in the lab (T01–T17).
