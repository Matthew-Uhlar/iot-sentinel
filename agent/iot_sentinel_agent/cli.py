"""Command-line entry point for the IoT Sentinel home scanner (Phases 1 and 2)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from pydantic import ValidationError

from iot_sentinel_agent.config import load_config
from iot_sentinel_agent.oui import OuiLookup
from iot_sentinel_agent.scanner import NetworkScanner, load_baseline_identities
from iot_sentinel_agent.subnet_guard import SubnetViolationError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="iot-sentinel-agent",
        description=(
            "Read-only, subnet-locked home network discovery, fingerprinting and "
            "risk scoring agent. Prints a structured JSON scan report for devices "
            "inside ALLOWED_SUBNET."
        ),
    )
    parser.add_argument(
        "--subnet",
        help="Allowed home subnet in strict IPv4 CIDR notation (overrides ALLOWED_SUBNET).",
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        help="Path to a local .env file (default: auto-discover .env).",
    )
    parser.add_argument(
        "--config",
        type=Path,
        help="Optional path to a JSON config file.",
    )
    parser.add_argument(
        "--agent-id",
        help="Identifier for this agent instance (overrides AGENT_ID).",
    )
    parser.add_argument(
        "--ports",
        help="Comma-separated TCP ports to check (default: 22,23,80,443,554,1883,8080,8443).",
    )
    parser.add_argument(
        "--rate-limit",
        type=float,
        help="Max port probes per second (1 to 100; default: 20).",
    )
    parser.add_argument(
        "--skip-ports",
        action="store_true",
        help="Run host discovery only without checking TCP ports.",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        help=(
            "Optional path to a previous JSON scan report used to flag newly "
            "appeared devices."
        ),
    )
    parser.add_argument(
        "--oui-file",
        type=Path,
        help="Optional local IEEE oui.csv file to supplement the bundled OUI registry.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Optional path to save the JSON report (keep saved reports inside git-ignored scans/).",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="Print single-line compact JSON instead of pretty-printed JSON.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        config = load_config(
            env_file=args.env_file,
            config_file=args.config,
            overrides={
                "allowed_subnet": args.subnet,
                "agent_id": args.agent_id,
                "scan_ports": args.ports,
                "rate_limit_per_sec": args.rate_limit,
            },
        )
        known_identities = (
            load_baseline_identities(args.baseline) if args.baseline is not None else None
        )
        oui_lookup = OuiLookup(oui_csv_path=args.oui_file)
    except (SubnetViolationError, ValidationError, ValueError, OSError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    scanner = NetworkScanner(
        config,
        oui_lookup=oui_lookup,
        known_identities=known_identities,
    )
    report = scanner.run_scan(skip_ports=args.skip_ports)
    indent = None if args.compact else 2
    payload = report.model_dump_json(indent=indent)

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload + "\n", encoding="utf-8")

    print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
