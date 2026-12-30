"""Small command line helper.

Usage:
    python -m soc validate-config config/lab.local.json
    python -m soc validate-config --template config/lab.example.json

Exit codes: 0 = valid, 1 = validation problems, 2 = file problem.
This tool only reads a configuration file. It changes nothing.
"""

from __future__ import annotations

import argparse
import sys

from .config import ConfigError, load_config


def main(argv: list[str] | None = None) -> int:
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
    args = parser.parse_args(argv)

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
    return 2  # pragma: no cover - argparse enforces the choices


if __name__ == "__main__":
    sys.exit(main())
