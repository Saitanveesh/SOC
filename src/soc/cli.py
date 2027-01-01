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

Exit codes: 0 = success, 1 = validation problems or rejected log
entries, 2 = file problem. Everything is local and offline; the
event database is a local SQLite file, never committed to Git.
"""

from __future__ import annotations

import argparse
import json
import sys

from .config import ConfigError, load_config
from .ingest import FORMATS, IngestContext, load_role_map, parse_log_file
from .monitoring import SEVERITIES
from .storage import EventStore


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
        "--format", required=True, choices=FORMATS, help="log format"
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
    return parser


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

    return 2  # pragma: no cover - argparse enforces the choices


if __name__ == "__main__":
    sys.exit(main())
