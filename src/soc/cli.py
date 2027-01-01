"""Small command line helper.

Usage:
    python -m soc validate-config config/lab.local.json
    python -m soc validate-config --template config/lab.example.json
    python -m soc import-logs --format wazuh --db events.db \
        --instance PTI-01 --exercise EX-001 \
        --role-map monitoring/samples/role-map.example.json \
        monitoring/samples/wazuh.synthetic.jsonl
    python -m soc list-events --db events.db --min-severity high
    python -m soc stats --db events.db
    python -m soc incidents list --db events.db
    python -m soc incidents create --db events.db --id INC-001 \
        --exercise EX-001 --instance PTI-01 --alert ALERT-... \
        --summary "What the blue team is investigating"
    python -m soc incidents update --db events.db --id INC-001 \
        --status resolved --resolution "What fixed it"

    python -m soc init-db --db soc.db
    python -m soc seed-demo --db soc.db
    python -m soc create-user --db soc.db --username alice --role analyst
    python -m soc serve --db soc.db --host 127.0.0.1 --port 8765
    python -m soc backup --db soc.db --out soc-backup.db
    python -m soc restore --db soc.db --in soc-backup.db
    python -m soc verify-install --db soc.db
    python -m soc serve --db soc.db --mode laboratory \
        --config private/lab-config.json
    python -m soc create-admin --db soc.db --username lead \
        --mode laboratory
    python -m soc isolation-attest --config private/lab-config.json \
        --by "Lab administrator" \
        --checks exercise_network_isolated,no_internet_route,\
no_campus_route,management_restricted,firewall_rules_checked
    python -m soc ingestion run --db soc.db \
        --config private/lab-config.json --mode laboratory
    python -m soc ingestion status --db soc.db \
        --config private/lab-config.json
    python -m soc proxmox-health --config private/lab-config.json
    python -m soc wazuh-health --config private/lab-config.json

Laboratory mode is fail-closed: demo seed/credentials, mock
adapters and synthetic records are refused; unavailable real
infrastructure is reported down, never faked.

Exit codes: 0 = success, 1 = validation problems or rejected log
entries, 2 = file problem. Everything is local and offline; the
event database is a local SQLite file, never committed to Git.
Passwords are never taken from the command line (they would leak
into shell history and process lists): create-user reads
SOC_USER_PASSWORD, a named environment variable, or prompts.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from .config import ConfigError, load_config
from .ingest import FORMATS, IngestContext, load_role_map, parse_log_file
from .monitoring import SEVERITIES
from .storage import EventStore

# zeek/linux parsers arrive with the platform modules; accept the
# names now so scripts do not break when they land.
IMPORT_FORMATS = tuple(dict.fromkeys((*FORMATS, "zeek", "linux")))


def _add_mode(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--mode", choices=("development", "laboratory"),
        help="development (demo/mock labelled) or laboratory "
             "(fail-closed, real infrastructure only)",
    )
    parser.add_argument(
        "--config", help="private lab configuration JSON file"
    )


def _add_db(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--db", required=True, help="path to the local SQLite event database"
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="soc", description="SOC foundation helper tools"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate = subparsers.add_parser(
        "validate-config", help="check a lab configuration file"
    )
    validate.add_argument("path", help="path to the JSON configuration file")
    validate.add_argument(
        "--template",
        action="store_true",
        help="allow empty placeholders (for the committed example file)",
    )

    import_logs = subparsers.add_parser(
        "import-logs", help="import an exported Wazuh/Suricata/Sysmon log file"
    )
    import_logs.add_argument("path", help="path to the exported log file")
    import_logs.add_argument(
        "--format", required=True, choices=IMPORT_FORMATS, help="log format"
    )
    _add_db(import_logs)
    import_logs.add_argument(
        "--instance", required=True, help="instance ID, e.g. PTI-01"
    )
    import_logs.add_argument("--exercise", required=True, help="exercise ID")
    import_logs.add_argument(
        "--role-map",
        help="JSON file mapping addresses/hostnames to role names",
    )
    _add_mode(import_logs)
    import_logs.add_argument(
        "--synthetic",
        action="store_true",
        help="mark imported records as synthetic sample data",
    )

    list_events = subparsers.add_parser(
        "list-events", help="list stored events as JSON"
    )
    _add_db(list_events)
    list_events.add_argument(
        "--kind", help="endpoint_event, network_event or security_alert"
    )
    list_events.add_argument("--min-severity", choices=SEVERITIES)
    list_events.add_argument("--exercise")
    list_events.add_argument("--instance")
    list_events.add_argument("--source", help="wazuh, suricata or sysmon")
    list_events.add_argument("--since", help="ISO 8601 timestamp, inclusive")
    list_events.add_argument("--until", help="ISO 8601 timestamp, inclusive")
    list_events.add_argument("--text", help="substring search over summaries")
    list_events.add_argument("--limit", type=int, default=100)
    list_events.add_argument("--offset", type=int, default=0)

    stats = subparsers.add_parser("stats", help="event and incident counts as JSON")
    _add_db(stats)

    incidents = subparsers.add_parser("incidents", help="work incident records")
    incident_sub = incidents.add_subparsers(dest="incident_command", required=True)
    inc_list = incident_sub.add_parser("list", help="list incidents as JSON")
    _add_db(inc_list)
    inc_list.add_argument("--status")
    inc_list.add_argument("--exercise")
    inc_create = incident_sub.add_parser("create", help="open an incident for an alert")
    _add_db(inc_create)
    inc_create.add_argument("--id", required=True, dest="incident_id")
    inc_create.add_argument("--exercise", required=True)
    inc_create.add_argument("--instance", required=True)
    inc_create.add_argument("--alert", required=True, help="stored alert/event ID")
    inc_create.add_argument("--summary", required=True)
    inc_create.add_argument("--assigned-to", default="")
    inc_create.add_argument("--synthetic", action="store_true")
    inc_update = incident_sub.add_parser("update", help="update an incident")
    _add_db(inc_update)
    inc_update.add_argument("--id", required=True, dest="incident_id")
    inc_update.add_argument("--status")
    inc_update.add_argument("--assigned-to")
    inc_update.add_argument("--resolution")

    serve = subparsers.add_parser(
        "serve", help="run the local web interface and API"
    )
    _add_db(serve)
    serve.add_argument("--host", default="127.0.0.1",
                       help="bind address (default 127.0.0.1, this machine only)")
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--web-dir", help="folder with index.html/app.js/styles.css")
    _add_mode(serve)

    init_db = subparsers.add_parser("init-db", help="create the platform database")
    _add_db(init_db)

    create_user = subparsers.add_parser("create-user", help="create a platform user")
    _add_db(create_user)
    create_user.add_argument("--username", required=True)
    create_user.add_argument(
        "--role", required=True, choices=("viewer", "analyst", "admin", "faculty", "student")
    )
    create_user.add_argument(
        "--password-env",
        help="name of an environment variable holding the password "
             "(default SOC_USER_PASSWORD, else prompt)",
    )

    _add_mode(create_user)
    create_admin = subparsers.add_parser(
        "create-admin",
        help="create the unique laboratory administrator (strong "
             "password policy in laboratory mode)",
    )
    _add_db(create_admin)
    create_admin.add_argument("--username", required=True)
    create_admin.add_argument("--password-env")
    _add_mode(create_admin)

    seed_demo = subparsers.add_parser(
        "seed-demo", help="seed labelled synthetic demo data and demo users"
    )
    _add_db(seed_demo)
    _add_mode(seed_demo)

    backup = subparsers.add_parser("backup", help="back up the platform database")
    _add_db(backup)
    backup.add_argument("--out", required=True, help="backup file to write")

    restore = subparsers.add_parser("restore", help="restore a database backup")
    _add_db(restore)
    restore.add_argument("--in", required=True, dest="source",
                         help="backup file to restore from")

    verify = subparsers.add_parser(
        "verify-install", help="check Python, modules, database and web files"
    )
    verify.add_argument("--db", help="optional platform database to check")
    verify.add_argument("--web-dir", help="folder with the web interface files")
    _add_mode(verify)

    attest = subparsers.add_parser(
        "isolation-attest",
        help="record network isolation attestation in the lab config",
    )
    attest.add_argument("--config", required=True)
    attest.add_argument("--by", required=True, help="who verified isolation")
    attest.add_argument(
        "--checks", required=True,
        help="comma-separated verified check names",
    )

    ingestion = subparsers.add_parser(
        "ingestion", help="continuous log ingestion service"
    )
    ingestion_sub = ingestion.add_subparsers(
        dest="ingestion_command", required=True
    )
    for name, help_text in (
        ("run", "run ingestion in the foreground"),
        ("poll", "poll every source once and print the report"),
        ("status", "print ingestion source status as JSON"),
    ):
        sub = ingestion_sub.add_parser(name, help=help_text)
        _add_db(sub)
        _add_mode(sub)

    for name, help_text in (
        ("proxmox-health", "check the real Proxmox API connection"),
        ("wazuh-health", "check the real Wazuh manager API connection"),
    ):
        sub = subparsers.add_parser(name, help=help_text)
        _add_mode(sub)

    detection = subparsers.add_parser(
        "detection", help="detection engineering rules")
    det_sub = detection.add_subparsers(dest="detection_command", required=True)
    for name, help_text in (("seed", "seed built-in defensive rules"),
                            ("list", "list rules as JSON"),
                            ("evaluate", "evaluate rules over stored events")):
        sub = det_sub.add_parser(name, help=help_text)
        _add_db(sub)
        if name == "evaluate":
            sub.add_argument("--exercise")
            sub.add_argument("--instance")
            sub.add_argument("--full", action="store_true",
                             help="explicit full reprocess")

    ioc = subparsers.add_parser("ioc", help="offline threat intelligence")
    ioc_sub = ioc.add_subparsers(dest="ioc_command", required=True)
    ioc_import = ioc_sub.add_parser("import", help="import IOC CSV/JSON file")
    ioc_import.add_argument("path")
    _add_db(ioc_import)
    ioc_list = ioc_sub.add_parser("list", help="list IOCs as JSON")
    _add_db(ioc_list)
    ioc_list.add_argument("--active", action="store_true")
    ioc_match = ioc_sub.add_parser("match", help="match IOCs against events")
    _add_db(ioc_match)
    ioc_match.add_argument("--exercise")
    ioc_match.add_argument("--instance")

    forensics = subparsers.add_parser(
        "forensics-report", help="investigation report (Markdown)")
    _add_db(forensics)
    forensics.add_argument("--exercise")
    forensics.add_argument("--instance")

    ai_eval = subparsers.add_parser(
        "ai-eval", help="local AI evaluation on synthetic labelled cases")
    ai_eval.add_argument("--markdown", action="store_true")

    mfa = subparsers.add_parser("mfa", help="multi-factor authentication")
    mfa_sub = mfa.add_subparsers(dest="mfa_command", required=True)
    for name, help_text in (
            ("enrol", "enrol a user (secret shown once)"),
            ("confirm", "confirm enrolment with a code"),
            ("status", "show MFA status"),
            ("reset", "administrator reset of a user's MFA")):
        sub = mfa_sub.add_parser(name, help=help_text)
        _add_db(sub)
        sub.add_argument("--username", required=True)
        if name == "confirm":
            sub.add_argument("--code", required=True)

    verify_backup = subparsers.add_parser(
        "verify-backup", help="verify a backup file and its manifest")
    verify_backup.add_argument("path")
    verify_backup.add_argument("--require-manifest", action="store_true")

    doctor = subparsers.add_parser(
        "doctor", help="offline deployment preflight checks")
    _add_db(doctor)
    doctor.add_argument("--config")
    doctor.add_argument("--host", default="127.0.0.1")
    doctor.add_argument("--port", type=int, default=8765)
    doctor.add_argument("--json", action="store_true")

    retention = subparsers.add_parser(
        "retention", help="storage statistics and archival")
    ret_sub = retention.add_subparsers(dest="retention_command",
                                       required=True)
    ret_stats = ret_sub.add_parser("stats", help="storage statistics JSON")
    _add_db(ret_stats)
    ret_archive = ret_sub.add_parser(
        "archive", help="archive old events (dry-run unless --apply)")
    _add_db(ret_archive)
    ret_archive.add_argument("--archive-dir", default="archives")
    ret_archive.add_argument("--apply", action="store_true")

    correlate = subparsers.add_parser(
        "correlate", help="run event correlation (incremental default)")
    _add_db(correlate)
    correlate.add_argument("--exercise")
    correlate.add_argument("--instance")
    correlate.add_argument("--full", action="store_true",
                           help="explicit full reprocess of all records")

    twin = subparsers.add_parser(
        "twin", help="cyber digital twin state and snapshots")
    twin_sub = twin.add_subparsers(dest="twin_command", required=True)
    for name, help_text in (
            ("show", "current twin state as JSON"),
            ("snapshot", "save a twin snapshot"),
            ("snapshots", "list twin snapshots"),
            ("diff", "diff two twin snapshots")):
        sub = twin_sub.add_parser(name, help=help_text)
        _add_db(sub)
        sub.add_argument("--instance", default="PTI-01")
        sub.add_argument("--exercise")
        if name == "diff":
            sub.add_argument("--a", required=True)
            sub.add_argument("--b", required=True)

    for name, help_text in (
            ("coverage", "detection coverage analysis as JSON"),
            ("posture", "explainable security posture as JSON"),
            ("reconstruction", "incident reconstruction (Markdown)"),
            ("replay", "read-only replay frames as JSON"),
            ("recommendations", "adaptive defensive recommendations")):
        sub = subparsers.add_parser(name, help=help_text)
        _add_db(sub)
        sub.add_argument("--instance", default="PTI-01")
        sub.add_argument("--exercise")
        if name in ("reconstruction", "replay"):
            sub.add_argument("--incident")

    rule_validate = subparsers.add_parser(
        "rule-validate",
        help="validate detection rules on synthetic labelled data")
    _add_db(rule_validate)
    rule_validate.add_argument("--seed", type=int, default=42)

    research = subparsers.add_parser(
        "research-eval",
        help="synthetic digital-twin research evaluation")
    research.add_argument("--seed", type=int, default=7)
    research.add_argument(
        "--scales", default="1000,10000",
        help="comma-separated synthetic event counts")

    faculty = subparsers.add_parser(
        "faculty-report", help="class performance report (Markdown)")
    _add_db(faculty)
    faculty.add_argument("--class-group")
    faculty.add_argument("--assignment")

    validation = subparsers.add_parser(
        "validation",
        help="continuous security validation campaigns and controls")
    val_sub = validation.add_subparsers(
        dest="validation_command", required=True)
    for name, help_text in (
            ("campaigns", "list validation campaigns"),
            ("create-campaign", "create a validation campaign"),
            ("run-campaign", "run one campaign (incremental)"),
            ("run-due", "run every due scheduled campaign"),
            ("history", "campaign run history"),
            ("controls", "security control validation as JSON"),
            ("gaps", "detection gap analysis as JSON"),
            ("assessment", "evidence-backed assessment (Markdown)"),
            ("simulations", "benign simulation catalogue"),
            ("simulate", "run one benign simulation in isolation"),
            ("autonomous-catalogue",
             "approved autonomous validation test catalogue"),
            ("autonomous-requests", "list autonomous validation requests"),
            ("autonomous-request",
             "request approval-gated autonomous validation"),
            ("autonomous-approve", "admin-approve a validation request"),
            ("autonomous-reject", "admin-reject a validation request"),
            ("autonomous-run", "run an approved validation request"),
            ("autonomous-stop",
             "emergency stop (admin/faculty) a validation request"),
            ("autonomous-report", "autonomous validation report")):
        sub = val_sub.add_parser(name, help=help_text)
        _add_db(sub)
        sub.add_argument("--instance", default="PTI-01")
        sub.add_argument("--exercise")
        _add_mode(sub)
        if name == "create-campaign":
            sub.add_argument("--name", required=True)
            sub.add_argument(
                "--checks", default="",
                help="comma-separated check IDs")
            sub.add_argument(
                "--simulations", default="",
                help="comma-separated simulation IDs")
            sub.add_argument("--interval-minutes", type=int)
            sub.add_argument("--created-by", default="cli")
        if name in ("run-campaign", "history"):
            sub.add_argument("--id", type=int, required=True)
        if name == "run-campaign":
            sub.add_argument("--force", action="store_true",
                             help="run even if inputs are unchanged")
        if name == "assessment":
            sub.add_argument(
                "--scope", choices=("asset", "exercise", "range"),
                default="range")
            sub.add_argument("--asset")
        if name == "simulate":
            sub.add_argument("--id", required=True,
                             help="simulation ID from the catalogue")
            sub.add_argument("--seed", type=int, default=42)
        if name.startswith("autonomous-"):
            sub.add_argument("--actor", default="cli")
            sub.add_argument(
                "--role", default="analyst",
                choices=("admin", "analyst", "viewer", "faculty",
                         "student"))
        if name == "autonomous-request":
            sub.add_argument("--tests", required=True,
                             help="comma-separated catalogue test IDs")
            sub.add_argument("--victim", required=True,
                             help="registered victim asset ID")
            sub.add_argument("--window-start", required=True)
            sub.add_argument("--window-end", required=True)
            sub.add_argument("--schedule-at")
        if name in ("autonomous-approve", "autonomous-reject",
                    "autonomous-run", "autonomous-stop",
                    "autonomous-report"):
            sub.add_argument("--id", required=True,
                             help="autonomous validation request ID")
        if name == "autonomous-run":
            sub.add_argument("--remediation-recorded",
                             action="store_true")
    return parser


def _verify_install(db_path: str | None, web_dir: str | None,
                    mode: str | None = None,
                    config_path: str | None = None) -> int:
    """Print PASS/FAIL lines; exit 0 only when every check passes."""
    checks: list[tuple[str, bool, str]] = []

    version = sys.version_info
    checks.append((
        "python version",
        version >= (3, 11),
        f"{version.major}.{version.minor}.{version.micro} (need 3.11+)",
    ))

    for module_name in (
        "soc.config", "soc.monitoring", "soc.ingest", "soc.storage",
        "soc.ai.analysis", "soc.ai.catalogue", "soc.ai.evaluation",
        "soc.ai_service", "soc.server", "soc.demo",
        "soc.platform", "soc.vm", "soc.exercises",
        "soc.automation", "soc.correlation", "soc.mode",
        "soc.proxmox", "soc.wazuh", "soc.ingestion_service",
        "soc.adapters", "soc.profiles", "soc.detection", "soc.forensics",
        "soc.threat_intel", "soc.topology", "soc.soar", "soc.ai_eval",
        "soc.faculty", "soc.mfa", "soc.tls_config", "soc.twin",
        "soc.posture", "soc.reconstruction", "soc.coverage",
        "soc.rule_validation", "soc.adaptive", "soc.replay",
        "soc.research_eval", "soc.controls", "soc.gaps",
        "soc.assessment", "soc.validation_engine", "soc.bas",
        "soc.rule_lifecycle", "soc.autonomous_validation",
    ):
        try:
            __import__(module_name)
            checks.append((f"import {module_name}", True, ""))
        except ImportError as exc:
            checks.append((f"import {module_name}", False, str(exc)))

    if db_path:
        try:
            from .server import load_domain

            domain = load_domain(db_path)
            integrity = domain.platform.integrity_check()
            ok = integrity.get("ok", False) if isinstance(integrity, dict) \
                else bool(integrity)
            checks.append(("database integrity", bool(ok), str(integrity)))
            checks.append((
                "database readable", True,
                f"{domain.store.stats()['total_events']} events",
            ))
        except Exception as exc:
            checks.append(("database integrity", False, str(exc)))

    root = Path(__file__).resolve().parents[2]
    web = Path(web_dir or os.environ.get("SOC_WEB_DIR") or root / "web")
    for filename in ("index.html", "app.js", "styles.css"):
        checks.append((
            f"web file {filename}", (web / filename).is_file(), str(web / filename)
        ))

    example = root / "config" / "lab.fictional.example.json"
    try:
        load_config(str(example), strict=True)
        checks.append(("config example validates", True, str(example)))
    except Exception as exc:
        checks.append(("config example validates", False, str(exc)))

    from .mode import resolve_config

    try:
        lab_config = resolve_config(cli_mode=mode, config_path=config_path)
        checks.append(("mode", True, lab_config.mode))
    except Exception as exc:
        lab_config = None
        checks.append(("mode", False, str(exc)))
    if lab_config is not None and lab_config.mode == "laboratory":
        if db_path:
            try:
                from .mode import lab_start_errors
                from .server import load_domain

                domain = load_domain(db_path, config=lab_config)
                errors = lab_start_errors(
                    domain.platform, lab_config, "127.0.0.1"
                )
                checks.append((
                    "laboratory start rules", not errors,
                    "; ".join(errors) or "demo-free, attested, admin set",
                ))
                adapters = domain.adapters
                health = adapters.health() if adapters else {}
                for name in ("proxmox", "wazuh", "ingestion"):
                    state = health.get(name, {})
                    checks.append((
                        f"adapter {name}",
                        state.get("status") in ("healthy", "ok"),
                        f"{state.get('status', 'unavailable')}: "
                        f"{state.get('detail', 'not configured')}",
                    ))
            except Exception as exc:
                checks.append(("laboratory start rules", False, str(exc)))
        else:
            checks.append((
                "laboratory start rules", False,
                "laboratory verification needs --db",
            ))

    all_ok = True
    for name, ok, detail in checks:
        all_ok = all_ok and ok
        line = f"{'PASS' if ok else 'FAIL'} {name}"
        if detail:
            line += f" ({detail})"
        print(line)
    return 0 if all_ok else 1


def _validation_context(args, platform, store, lab_config) -> dict:
    """Gather current state for validation checks (bounded reads)."""
    from .controls import evaluate_controls
    from .coverage import analyze_coverage
    from .detection import DetectionEngine
    from .gaps import analyze_gaps
    from .posture import assess_posture
    from .rule_validation import ValidationStore
    from .twin import build_twin

    twin = build_twin(platform, store, instance_id=args.instance,
                      exercise_id=args.exercise)
    engine = DetectionEngine(args.db)
    try:
        engine.seed_builtin_rules()
        rules = engine.list_rules()
    finally:
        engine.close()
    with ValidationStore(args.db) as validations:
        runs = validations.list_runs(limit=1)
    validation_run = runs[0] if runs else None
    coverage = analyze_coverage(
        rules=rules, store=store, platform=platform,
        instance_id=args.instance, exercise_id=args.exercise,
        validation_run=validation_run, twin=twin)
    records = store.query(exercise_id=args.exercise,
                          instance_id=args.instance, limit=1000)
    controls = evaluate_controls(
        twin=twin, coverage=coverage, platform=platform, store=store,
        config=lab_config.to_dict(), mode=lab_config.mode,
        records=records)
    gaps = analyze_gaps(coverage=coverage, controls=controls,
                        twin=twin, records=records,
                        validation_run=validation_run)
    posture = assess_posture(
        twin, coverage=coverage,
        incidents=store.list_incidents(exercise_id=args.exercise))
    return {
        "twin": twin, "coverage": coverage, "controls": controls,
        "gaps": gaps, "posture": posture, "records": records,
        "rules": rules, "validation_run": validation_run,
    }


def _validation_command(args, platform, store, lab_config):
    from .validation_engine import (
        CampaignStore, create_campaign, due_campaigns, list_campaigns,
        list_runs, run_campaign,
    )

    command = args.validation_command
    if command == "simulations":
        from .bas import list_simulations

        return {"items": list_simulations(),
                "note": "labelled synthetic records in an isolated "
                        "store; not real-world proof"}
    if command == "simulate":
        from .bas import run_simulation
        from .detection import DetectionEngine

        engine = DetectionEngine(args.db)
        try:
            engine.seed_builtin_rules()
            return run_simulation(args.id, engine.list_rules(),
                                  seed=args.seed)
        finally:
            engine.close()

    if command.startswith("autonomous-"):
        from pathlib import Path

        from .autonomous_validation import AutonomousValidation
        from .detection import DetectionEngine
        from .profiles import load_exercise_packs

        victims = [a for a in platform.list_assets()
                   if a.get("role") == "victim"]
        try:
            packs = load_exercise_packs(
                Path(__file__).resolve().parents[2]
                / "scenarios" / "packs")
            approved_packs = [
                str(pack.get("scenario_id")) for pack in packs
                if pack.get("scenario_id")] or None
        except Exception:
            approved_packs = None
        with AutonomousValidation(args.db) as service:
            if command == "autonomous-catalogue":
                return {"items": service.catalogue(),
                        "authorized_victims": victims,
                        "note": "approval-gated autonomous "
                                "validation of predefined "
                                "non-destructive tests"}
            if command == "autonomous-requests":
                return {"items": service.list_requests()}
            if command == "autonomous-request":
                if not args.exercise:
                    raise ValueError("--exercise is required")
                return service.create_request(
                    args.actor, authorized_victims=victims,
                    approved_packs=approved_packs,
                    test_ids=[t.strip() for t in args.tests.split(",")
                              if t.strip()],
                    victim_asset_id=args.victim,
                    exercise_id=args.exercise,
                    instance_id=args.instance,
                    window_start=args.window_start,
                    window_end=args.window_end,
                    schedule_at=args.schedule_at)
            if command == "autonomous-approve":
                return service.approve(args.id, args.actor, args.role)
            if command == "autonomous-reject":
                return service.reject(args.id, args.actor, args.role)
            if command == "autonomous-stop":
                return service.stop(args.id, args.actor, args.role)
            if command == "autonomous-report":
                return service.report_markdown(args.id)
            if command == "autonomous-run":
                engine = DetectionEngine(args.db)
                try:
                    engine.seed_builtin_rules()
                    rules = engine.list_rules()
                finally:
                    engine.close()
                return service.run(
                    args.id, actor=args.actor, mode=lab_config,
                    rules=rules, authorized_victims=victims,
                    approved_packs=approved_packs, store=store,
                    platform=platform,
                    remediation_recorded=args.remediation_recorded)
    with CampaignStore(args.db) as campaigns:
        if command == "campaigns":
            return {"items": list_campaigns(campaigns)}
        if command == "create-campaign":
            definition = {
                "name": args.name,
                "instance_id": args.instance,
                "exercise_id": args.exercise,
                "checks": [c.strip() for c in args.checks.split(",")
                           if c.strip()],
                "simulations": [s.strip()
                                for s in args.simulations.split(",")
                                if s.strip()],
                "schedule_interval_minutes": args.interval_minutes,
            }
            return create_campaign(campaigns, definition,
                                   args.created_by)
        if command == "history":
            return {"items": list_runs(campaigns, args.id)}
        context = _validation_context(args, platform, store, lab_config)
        if command == "controls":
            return context["controls"]
        if command == "gaps":
            return context["gaps"]
        if command == "assessment":
            from .assessment import assessment_markdown, build_assessment
            from .rule_validation import ValidationStore

            with ValidationStore(args.db) as validations:
                history = validations.list_runs(limit=20)
            report = build_assessment(
                args.scope, asset_id=args.asset,
                exercise_id=args.exercise, instance_id=args.instance,
                coverage=context["coverage"],
                controls=context["controls"],
                posture=context["posture"], gaps=context["gaps"],
                twin=context["twin"], validation_history=history,
                evidence=platform.list_evidence(),
                mode=lab_config.mode)
            return assessment_markdown(report)
        if command == "run-campaign":
            return run_campaign(campaigns, args.id, context,
                                force=args.force)
        if command == "run-due":
            due = due_campaigns(campaigns)
            return {"due": len(due), "runs": [
                run_campaign(campaigns, campaign["id"], context)
                for campaign in due]}
    raise ValueError(f"unknown validation command {command!r}")


def _main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.command == "validate-config":
        try:
            config = load_config(args.path, strict=not args.template)
        except ConfigError as exc:
            print(f"{args.path} is not valid yet:")
            for error in exc.errors:
                print(f"  - {error}")
            missing = any("not found" in error for error in exc.errors)
            return 2 if missing else 1
        mode = "template" if args.template else "strict"
        print(
            f"{args.path} is a valid {mode} configuration "
            f"for instance {config['instance_id']}."
        )
        return 0

    if args.command == "import-logs":
        from .mode import resolve_config

        try:
            lab_config = resolve_config(
                cli_mode=args.mode, config_path=args.config
            )
        except ValueError as exc:
            print(str(exc))
            return 1
        if lab_config.mode == "laboratory" and args.synthetic:
            print(
                "laboratory mode refuses synthetic log records; "
                "import genuine lab logs without --synthetic"
            )
            return 1
        try:
            role_map = load_role_map(args.role_map) if args.role_map else {}
            ctx = IngestContext(
                instance_id=args.instance,
                exercise_id=args.exercise,
                role_map=role_map,
                synthetic=args.synthetic,
            )
            result = parse_log_file(args.path, args.format, ctx)
        except ValueError as exc:
            print(str(exc))
            return 2 if "not found" in str(exc) else 1
        with EventStore(args.db) as store:
            outcome = store.insert_many(result.records)
        print(
            f"imported {outcome['imported']}, "
            f"duplicates {outcome['duplicates']}, "
            f"rejected {len(result.rejected) + len(outcome['rejected'])}"
        )
        for entry in result.rejected[:10]:
            print(f"  - line {entry.line}: {entry.reason}")
        for reason in outcome["rejected"][:10]:
            print(f"  - {reason}")
        return 1 if result.rejected or outcome["rejected"] else 0

    if args.command == "list-events":
        try:
            with EventStore(args.db) as store:
                records = store.query(
                    kind=args.kind,
                    min_severity=args.min_severity,
                    exercise_id=args.exercise,
                    instance_id=args.instance,
                    source=args.source,
                    since=args.since,
                    until=args.until,
                    text=args.text,
                    limit=args.limit,
                    offset=args.offset,
                )
        except ValueError as exc:
            print(str(exc))
            return 1
        print(json.dumps(records, indent=2, sort_keys=True))
        return 0

    if args.command == "stats":
        with EventStore(args.db) as store:
            print(json.dumps(store.stats(), indent=2, sort_keys=True))
        return 0

    if args.command == "incidents":
        try:
            with EventStore(args.db) as store:
                if args.incident_command == "list":
                    output = store.list_incidents(
                        status=args.status, exercise_id=args.exercise
                    )
                elif args.incident_command == "create":
                    output = store.create_incident(
                        incident_id=args.incident_id,
                        exercise_id=args.exercise,
                        instance_id=args.instance,
                        alert_id=args.alert,
                        summary=args.summary,
                        assigned_to=args.assigned_to,
                        synthetic=args.synthetic,
                    )
                else:
                    output = store.update_incident(
                        args.incident_id,
                        status=args.status,
                        assigned_to=args.assigned_to,
                        resolution=args.resolution,
                    )
        except ValueError as exc:
            print(str(exc))
            return 1
        print(json.dumps(output, indent=2, sort_keys=True))
        return 0

    if args.command == "init-db":
        from .server import load_domain

        domain = load_domain(args.db)
        print(f"database ready: {args.db}")
        if domain.mock_services:
            print(
                "note: fallback modules in use for "
                + ", ".join(domain.mock_services)
            )
        return 0

    if args.command == "seed-demo":
        from .mode import resolve_config

        try:
            lab_config = resolve_config(
                cli_mode=args.mode, config_path=args.config
            )
        except ValueError as exc:
            print(str(exc))
            return 1
        if lab_config.mode == "laboratory":
            print(
                "laboratory mode refuses demo seed data and demo "
                "credentials; create a unique administrator with "
                "create-admin instead"
            )
            return 1
        from .demo import seed_demo

        summary = seed_demo(args.db)
        print(json.dumps(summary, indent=2, sort_keys=True))
        print(
            "Demo data is synthetic. Demo passwords are documented in "
            "soc.demo; change them before real lab use."
        )
        return 0

    if args.command in ("create-user", "create-admin"):
        from .mode import resolve_config
        from .server import load_domain

        try:
            lab_config = resolve_config(
                cli_mode=args.mode, config_path=args.config
            )
        except ValueError as exc:
            print(str(exc))
            return 1
        if args.command == "create-admin":
            args.role = "admin"
            if lab_config.mode != "laboratory":
                lab_config = resolve_config(cli_mode="laboratory",
                                            config_path=args.config)

        env_name = args.password_env or "SOC_USER_PASSWORD"
        password = os.environ.get(env_name)
        if not password:
            password = getpass.getpass(f"Password for {args.username}: ")
            if password != getpass.getpass("Repeat password: "):
                print("passwords do not match")
                return 1
        if not password:
            print("password must not be empty")
            return 1
        try:
            user = load_domain(
                args.db, config=lab_config
            ).platform.create_user(
                args.username, password, args.role,
                strong_password=lab_config.mode == "laboratory",
            )
        except ValueError as exc:
            print(str(exc))
            return 1
        print(json.dumps(user or {"username": args.username,
                                  "role": args.role}, sort_keys=True))
        return 0

    if args.command == "serve":
        from .mode import resolve_config
        from .server import SOCApplication, make_server

        try:
            lab_config = resolve_config(
                cli_mode=args.mode, config_path=args.config
            )
            app = SOCApplication(
                args.db, web_dir=args.web_dir, config=lab_config,
                host=args.host,
            )
        except ValueError as exc:
            print(str(exc))
            return 1
        from .tls_config import (
            build_ssl_context, tls_errors, tls_settings,
        )

        settings = tls_settings(lab_config)
        errors = tls_errors(
            settings, host=args.host,
            laboratory=lab_config.mode == "laboratory")
        if errors:
            for error in errors:
                print(error)
            return 1
        ssl_context = build_ssl_context(settings)
        print(f"mode: {lab_config.mode}")
        server = make_server(args.host, args.port, app,
                             ssl_context=ssl_context)
        scheme = "https" if ssl_context else "http"
        print(f"SOC platform on {scheme}://{args.host}:{args.port}/ "
              f"(database {args.db}); Ctrl+C to stop")
        if app.domain.mock_services:
            print("note: fallback modules in use for "
                  + ", ".join(app.domain.mock_services))
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("stopped")
        finally:
            server.server_close()
        return 0

    if args.command == "backup":
        from .backup import create_backup

        try:
            result = create_backup(args.db, args.out, overwrite=True)
        except Exception as exc:
            print(f"backup failed: {exc}")
            return 1
        print(json.dumps(result, sort_keys=True, default=str))
        return 0

    if args.command == "restore":
        from .server import load_domain

        if not Path(args.source).is_file():
            print(f"backup file not found: {args.source}")
            return 2
        from .backup import restore_backup

        try:
            result = restore_backup(args.source, args.db, overwrite=True)
        except Exception as exc:
            print(f"restore failed: {exc}")
            return 1
        print(json.dumps(result, sort_keys=True, default=str))
        return 0

    if args.command == "verify-install":
        return _verify_install(args.db, args.web_dir, args.mode, args.config)

    if args.command == "isolation-attest":
        from datetime import datetime, timezone

        from .mode import REQUIRED_ISOLATION_CHECKS

        checks = [c.strip() for c in args.checks.split(",") if c.strip()]
        unknown = [c for c in checks if c not in REQUIRED_ISOLATION_CHECKS]
        if unknown:
            print(
                "unknown isolation checks: " + ", ".join(unknown)
                + "; required: " + ", ".join(REQUIRED_ISOLATION_CHECKS)
            )
            return 1
        missing = [c for c in REQUIRED_ISOLATION_CHECKS if c not in checks]
        if missing:
            print(
                "isolation attestation incomplete; missing: "
                + ", ".join(missing)
            )
            return 1
        try:
            data = json.loads(Path(args.config).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"cannot read lab config: {exc}")
            return 2
        if not isinstance(data, dict):
            print("lab config must be a JSON object")
            return 1
        data["isolation"] = {
            "verified_by": args.by,
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "checks": {name: True for name in REQUIRED_ISOLATION_CHECKS},
        }
        Path(args.config).write_text(
            json.dumps(data, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(f"isolation attested by {args.by} in {args.config}")
        return 0

    if args.command == "ingestion":
        from .mode import resolve_config
        from .server import load_domain

        try:
            lab_config = resolve_config(
                cli_mode=args.mode, config_path=args.config
            )
            domain = load_domain(args.db, config=lab_config)
        except ValueError as exc:
            print(str(exc))
            return 1
        service = getattr(domain.adapters, "ingestion", None)
        if service is None:
            print(
                "continuous ingestion is not configured in the lab "
                "config (ingestion.sources is empty)"
            )
            return 1
        if args.ingestion_command == "status":
            print(json.dumps(service.status(), indent=2, sort_keys=True,
                             default=str))
            return 0
        if args.ingestion_command == "poll":
            report = service.poll_once()
            print(json.dumps(report, indent=2, sort_keys=True, default=str))
            return 0
        print("ingestion running; Ctrl+C to stop")
        try:
            service.run_forever()
        except KeyboardInterrupt:
            print("stopped")
        return 0

    if args.command in ("proxmox-health", "wazuh-health"):
        from .adapters import build_adapters
        from .mode import resolve_config

        try:
            lab_config = resolve_config(
                cli_mode=args.mode, config_path=args.config
            )
        except ValueError as exc:
            print(str(exc))
            return 1
        adapters = build_adapters(lab_config, ":memory:")
        key = "proxmox" if args.command == "proxmox-health" else "wazuh"
        health = adapters.health().get("services", {}).get(key, {})
        print(json.dumps(health, indent=2, sort_keys=True, default=str))
        return 0 if health.get("status") in ("healthy", "ok") else 1


    if args.command == "detection":
        from .detection import DetectionEngine

        engine = DetectionEngine(args.db)
        try:
            if args.detection_command == "seed":
                result = engine.seed_builtin_rules()
            elif args.detection_command == "list":
                result = {"items": engine.list_rules()}
            else:
                with EventStore(args.db) as store:
                    run = (engine.evaluate if args.full
                           else engine.evaluate_incremental)
                    result = run(
                        store, exercise_id=args.exercise,
                        instance_id=args.instance)
        finally:
            engine.close()
        print(json.dumps(result, indent=2, sort_keys=True, default=str))
        return 0

    if args.command == "ioc":
        from .threat_intel import ThreatIntel

        intel = ThreatIntel(args.db)
        try:
            if args.ioc_command == "import":
                if args.path.lower().endswith(".csv"):
                    result = intel.import_csv(args.path)
                else:
                    result = intel.import_json(
                        json.loads(Path(args.path).read_text()))
            elif args.ioc_command == "list":
                result = {"items": intel.list_iocs(
                    active_only=args.active)}
            else:
                with EventStore(args.db) as store:
                    result = intel.match_events(
                        store, exercise_id=args.exercise,
                        instance_id=args.instance)
        except (ValueError, OSError) as exc:
            print(str(exc))
            return 1
        finally:
            intel.close()
        print(json.dumps(result, indent=2, sort_keys=True, default=str))
        return 0

    if args.command == "forensics-report":
        from .forensics import investigation_report, report_markdown
        from .platform import Platform

        with EventStore(args.db) as store:
            platform = Platform(args.db)
            try:
                report = investigation_report(
                    store, platform, instance_id=args.instance,
                    exercise_id=args.exercise)
            finally:
                platform.close()
        print(report_markdown(report))
        return 0

    if args.command == "ai-eval":
        from .ai_eval import report_markdown, run_evaluation

        result = run_evaluation()
        if args.markdown:
            print(report_markdown(result))
        else:
            print(json.dumps(result, indent=2, sort_keys=True, default=str))
        return 0

    if args.command == "mfa":
        from .mfa import MfaStore

        store = MfaStore(args.db)
        try:
            if args.mfa_command == "enrol":
                result = store.enrol(args.username)
                print("Store the secret and recovery codes safely; "
                      "they are shown once.")
            elif args.mfa_command == "confirm":
                result = store.confirm_enrolment(args.username, args.code)
            elif args.mfa_command == "status":
                result = store.status(args.username)
            else:
                result = store.admin_reset(args.username)
        except ValueError as exc:
            print(str(exc))
            return 1
        finally:
            store.close()
        print(json.dumps(result, indent=2, sort_keys=True, default=str))
        return 0

    if args.command == "faculty-report":
        from .faculty import FacultyService
        from .platform import Platform

        platform = Platform(args.db)
        try:
            service = FacultyService(args.db, platform=platform)
            print(service.performance_report_markdown(
                class_group=args.class_group,
                assignment_id=args.assignment))
        finally:
            platform.close()
        return 0


    if args.command == "verify-backup":
        from .backup import verify_backup

        result = verify_backup(
            args.path, require_manifest=args.require_manifest)
        print(json.dumps(result, indent=2, sort_keys=True, default=str))
        return 0 if result.get("ok") else 1

    if args.command == "doctor":
        from .doctor import format_report, run_doctor

        result = run_doctor(config_path=args.config, db_path=args.db,
                            host=args.host, port=args.port)
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True,
                             default=str))
        else:
            print(format_report(result))
        return 0 if result.get("ok") else 1

    if args.command == "retention":
        from .retention import archive_old_events, storage_stats

        try:
            if args.retention_command == "stats":
                result = storage_stats(args.db)
            else:
                result = archive_old_events(
                    args.db, archive_dir=args.archive_dir,
                    dry_run=not args.apply)
        except Exception as exc:
            print(f"retention failed: {exc}")
            return 1
        print(json.dumps(result, indent=2, sort_keys=True, default=str))
        return 0

    if args.command == "correlate":
        from .correlation import run_correlation, run_correlation_incremental

        if args.full and not (args.instance and args.exercise):
            print("correlate --full needs --instance and --exercise")
            return 2
        run = run_correlation if args.full else run_correlation_incremental
        with EventStore(args.db) as store:
            result = run(store, args.instance, args.exercise)
        result = {k: v for k, v in result.items() if k != "alerts"}
        print(json.dumps(result, indent=2, sort_keys=True, default=str))
        return 0


    if args.command in ("twin", "coverage", "posture", "reconstruction",
                        "replay", "recommendations", "rule-validate"):
        from .platform import Platform

        platform = Platform(args.db)
        try:
            with EventStore(args.db) as store:
                if args.command == "twin":
                    from .twin import TwinStore, build_twin

                    if args.twin_command in ("show", "snapshot"):
                        state = build_twin(
                            platform, store, instance_id=args.instance,
                            exercise_id=args.exercise)
                        if args.twin_command == "show":
                            result = state
                        else:
                            with TwinStore(args.db) as twins:
                                result = twins.save_snapshot(state)
                    elif args.twin_command == "snapshots":
                        with TwinStore(args.db) as twins:
                            result = {"items": twins.list_snapshots(
                                instance_id=args.instance,
                                exercise_id=args.exercise)}
                    else:
                        with TwinStore(args.db) as twins:
                            result = twins.diff_snapshots(args.a, args.b)
                elif args.command == "coverage":
                    from .coverage import analyze_coverage
                    from .detection import DetectionEngine
                    from .rule_validation import ValidationStore
                    from .twin import build_twin

                    engine = DetectionEngine(args.db)
                    try:
                        engine.seed_builtin_rules()
                        with ValidationStore(args.db) as validations:
                            runs = validations.list_runs(limit=1)
                        result = analyze_coverage(
                            rules=engine.list_rules(), store=store,
                            platform=platform,
                            instance_id=args.instance,
                            exercise_id=args.exercise,
                            validation_run=runs[0] if runs else None,
                            twin=build_twin(
                                platform, store,
                                instance_id=args.instance,
                                exercise_id=args.exercise))
                    finally:
                        engine.close()
                elif args.command == "posture":
                    from .coverage import analyze_coverage
                    from .detection import DetectionEngine
                    from .posture import assess_posture
                    from .twin import build_twin

                    twin_state = build_twin(
                        platform, store, instance_id=args.instance,
                        exercise_id=args.exercise)
                    engine = DetectionEngine(args.db)
                    try:
                        engine.seed_builtin_rules()
                        coverage = analyze_coverage(
                            rules=engine.list_rules(), store=store,
                            platform=platform,
                            instance_id=args.instance,
                            exercise_id=args.exercise, twin=twin_state)
                    finally:
                        engine.close()
                    result = assess_posture(
                        twin_state, coverage=coverage,
                        incidents=store.list_incidents(
                            exercise_id=args.exercise))
                elif args.command == "reconstruction":
                    from .reconstruction import (
                        reconstruct, reconstruction_markdown)

                    report = reconstruct(
                        store, platform, instance_id=args.instance,
                        exercise_id=args.exercise,
                        incident_id=args.incident)
                    print(reconstruction_markdown(report))
                    return 0
                elif args.command == "replay":
                    from .replay import build_replay

                    result = build_replay(
                        store, platform, instance_id=args.instance,
                        exercise_id=args.exercise,
                        incident_id=args.incident)
                elif args.command == "recommendations":
                    from .adaptive import recommend
                    from .coverage import analyze_coverage
                    from .detection import DetectionEngine
                    from .posture import assess_posture
                    from .twin import build_twin

                    twin_state = build_twin(
                        platform, store, instance_id=args.instance,
                        exercise_id=args.exercise)
                    engine = DetectionEngine(args.db)
                    try:
                        engine.seed_builtin_rules()
                        coverage = analyze_coverage(
                            rules=engine.list_rules(), store=store,
                            platform=platform,
                            instance_id=args.instance,
                            exercise_id=args.exercise, twin=twin_state)
                    finally:
                        engine.close()
                    incidents = store.list_incidents(
                        exercise_id=args.exercise)
                    posture = assess_posture(
                        twin_state, coverage=coverage,
                        incidents=incidents)
                    result = {
                        "recommendations": recommend(
                            twin=twin_state, posture=posture,
                            coverage=coverage, incidents=incidents),
                        "execution": "manual/recorded only",
                        "approval_required": True,
                    }
                else:  # rule-validate
                    from .detection import DetectionEngine
                    from .rule_validation import (
                        ValidationStore, validate_rules)

                    engine = DetectionEngine(args.db)
                    try:
                        engine.seed_builtin_rules()
                        result = validate_rules(
                            engine.list_rules(), seed=args.seed)
                    finally:
                        engine.close()
                    with ValidationStore(args.db) as validations:
                        result["id"] = validations.save_run(
                            result, label="cli")
                    result["data"] = (
                        "synthetic labelled dataset in an isolated "
                        "store; no records enter the platform database")
        except ValueError as exc:
            print(str(exc))
            return 1
        finally:
            platform.close()
        print(json.dumps(result, indent=2, sort_keys=True, default=str))
        return 0

    if args.command == "validation":
        from .mode import resolve_config
        from .platform import Platform

        try:
            lab_config = resolve_config(
                cli_mode=args.mode, config_path=args.config)
        except ValueError as exc:
            print(str(exc))
            return 1
        platform = Platform(args.db)
        try:
            with EventStore(args.db) as store:
                result = _validation_command(
                    args, platform, store, lab_config)
        except ValueError as exc:
            print(str(exc))
            return 1
        finally:
            platform.close()
        if isinstance(result, str):
            print(result)
        else:
            print(json.dumps(result, indent=2, sort_keys=True,
                             default=str))
        return 0

    if args.command == "research-eval":
        from .research_eval import run_evaluation

        try:
            scales = tuple(
                int(part) for part in args.scales.split(",")
                if part.strip())
        except ValueError:
            print("--scales must be comma-separated whole numbers")
            return 2
        result = run_evaluation(seed=args.seed, scales=scales)
        result["data"] = (
            "synthetic ground-truth scenario in isolated stores; "
            "measured on this machine, not lab validation")
        print(json.dumps(result, indent=2, sort_keys=True, default=str))
        return 0

    return 2  # pragma: no cover - argparse enforces the choices


def main(argv: list[str] | None = None) -> int:
    """CLI entry point; database errors are plain, never tracebacks."""
    import sqlite3

    try:
        return _main(argv)
    except sqlite3.DatabaseError as exc:
        print(f"database error: {exc}. Check the --db path; the file "
              "may be missing, corrupted, or not a SOC database.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
