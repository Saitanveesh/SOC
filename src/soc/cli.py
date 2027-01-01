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
        "--role", required=True, choices=("viewer", "analyst", "admin")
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
        "soc.adapters", "soc.profiles",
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


def main(argv: list[str] | None = None) -> int:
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
        print(f"mode: {lab_config.mode}")
        server = make_server(args.host, args.port, app)
        print(f"SOC platform on http://{args.host}:{args.port}/ "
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
        from .server import load_domain

        try:
            result = load_domain(args.db).platform.backup(args.out)
        except Exception as exc:
            print(f"backup failed: {exc}")
            return 1
        print(json.dumps(result or {"backup": args.out}, sort_keys=True))
        return 0

    if args.command == "restore":
        from .server import load_domain

        if not Path(args.source).is_file():
            print(f"backup file not found: {args.source}")
            return 2
        try:
            result = load_domain(args.db).platform.restore(args.source)
        except Exception as exc:
            print(f"restore failed: {exc}")
            return 1
        print(json.dumps(result or {"restored_from": args.source},
                         sort_keys=True))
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

    return 2  # pragma: no cover - argparse enforces the choices


if __name__ == "__main__":
    sys.exit(main())
