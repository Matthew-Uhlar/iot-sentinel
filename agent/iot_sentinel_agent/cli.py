"""Command-line entry point for the IoT Sentinel home scanner (Phases 1 to 5)."""

from __future__ import annotations

import argparse
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
from pydantic import ValidationError

from iot_sentinel_agent.command_consumer import (
    CommandConsumerError,
    run_command_consumer,
)
from iot_sentinel_agent.config import load_config
from iot_sentinel_agent.demo import generate_demo_scan
from iot_sentinel_agent.enforcers import create_enforcer
from iot_sentinel_agent.oui import OuiLookup
from iot_sentinel_agent.scanner import NetworkScanner, load_baseline_identities
from iot_sentinel_agent.servicebus_publisher import (
    ServiceBusPublishError,
    publish_scan_to_servicebus,
)
from iot_sentinel_agent.subnet_guard import SubnetViolationError
from iot_sentinel_agent.uploader import UploadError, upload_scan_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="iot-sentinel-agent",
        description=(
            "Read-only, subnet-locked home network discovery, fingerprinting and "
            "risk scoring agent. Supports DEMO_MODE=true and uploads over HTTP "
            "(local Docker Compose) or Azure Service Bus (Phase 5 cloud)."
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
        "--demo",
        action="store_true",
        default=None,
        help="Emit simulated synthetic devices instead of scanning the real LAN.",
    )
    parser.add_argument(
        "--real",
        action="store_true",
        help="Force a live LAN scan even if DEMO_MODE=true is set in .env.",
    )
    parser.add_argument(
        "--demo-two-step",
        action="store_true",
        help=(
            "In demo mode, emit wave 1 (23 baseline devices) followed by wave 2 "
            "(25 devices with overnight arrivals) so new_device alerts populate."
        ),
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
        "--upload",
        action="store_true",
        help="Upload the completed scan report via HTTP or Azure Service Bus.",
    )
    parser.add_argument(
        "--transport",
        choices=("auto", "http", "servicebus"),
        default="auto",
        help=(
            "Delivery transport for --upload: 'servicebus' uses Azure Service Bus, "
            "'http' posts to /api/scans and 'auto' chooses Service Bus when "
            "AZURE_SERVICEBUS_CONNECTION_STRING is configured."
        ),
    )
    parser.add_argument(
        "--servicebus-queue",
        help="Azure Service Bus queue name (default: AZURE_SERVICEBUS_SCAN_QUEUE or 'scan-reports').",
    )
    parser.add_argument(
        "--wait-for-platform",
        type=int,
        default=0,
        help="Wait up to N seconds for PLATFORM_API_URL/api/health before HTTP upload.",
    )
    parser.add_argument(
        "--api-url",
        help="Platform base URL for HTTP --upload (overrides PLATFORM_API_URL).",
    )
    parser.add_argument(
        "--api-token",
        help="Agent authentication token for HTTP --upload (overrides AGENT_API_TOKEN).",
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
    parser.add_argument(
        "--listen-commands",
        action="store_true",
        help=(
            "Listen on the Azure Service Bus 'commands' queue for human-approved "
            "apply/undo isolation commands and execute via --enforcer."
        ),
    )
    parser.add_argument(
        "--enforcer",
        choices=("simulated", "pihole", "alert_only"),
        default=None,
        help="Phase 7 enforcement adapter (default: ENFORCER_MODE env var or 'simulated').",
    )
    parser.add_argument(
        "--command-queue",
        help="Azure Service Bus command queue name (default: AZURE_SERVICEBUS_COMMAND_QUEUE or 'commands').",
    )
    parser.add_argument(
        "--max-commands",
        type=int,
        default=0,
        help="Stop listening after processing N commands (0 = keep listening until idle timeout).",
    )
    return parser


def _wait_for_health(api_url: str, max_seconds: int) -> None:
    health_url = f"{api_url.rstrip('/')}/api/health"
    deadline = time.monotonic() + max_seconds
    while time.monotonic() < deadline:
        try:
            resp = requests.get(health_url, timeout=3.0)
            if resp.status_code == 200:
                return
        except requests.RequestException:
            pass
        time.sleep(2.0)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    demo_override: bool | None = None
    if args.real:
        demo_override = False
    elif args.demo:
        demo_override = True

    try:
        config = load_config(
            env_file=args.env_file,
            config_file=args.config,
            overrides={
                "allowed_subnet": args.subnet,
                "agent_id": args.agent_id,
                "demo_mode": demo_override,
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

    if args.listen_commands:
        enforcer_mode = args.enforcer or os.getenv(
            "ENFORCER_MODE", "simulated" if config.demo_mode else "alert_only"
        )
        try:
            enforcer = create_enforcer(
                enforcer_mode,
                config.build_subnet_guard(),
                state_file=config.scan_output_dir / "simulated-enforcer-state.json",
            )
            sb_conn = os.getenv("AZURE_SERVICEBUS_COMMANDS_CONNECTION_STRING") or os.getenv(
                "AZURE_SERVICEBUS_CONNECTION_STRING", ""
            )
            queue_name = args.command_queue or os.getenv(
                "AZURE_SERVICEBUS_COMMAND_QUEUE", "commands"
            )
            api_url = args.api_url or os.getenv("PLATFORM_API_URL", "")
            api_token = args.api_token or os.getenv("AGENT_API_TOKEN", "")
            count = run_command_consumer(
                connection_string=sb_conn,
                queue_name=queue_name,
                enforcer=enforcer,
                api_url=api_url or None,
                api_token=api_token or None,
                max_commands=args.max_commands,
            )
            print(
                f"Processed {count} approved command(s) using '{enforcer.name}' enforcer.",
                file=sys.stderr,
            )
            return 0
        except (CommandConsumerError, ValueError) as exc:
            print(f"Command consumer error: {exc}", file=sys.stderr)
            return 3

    reports = []
    if config.demo_mode:
        if args.demo_two_step:
            now = datetime.now(timezone.utc)
            wave1 = generate_demo_scan(
                config,
                wave=1,
                oui_lookup=oui_lookup,
                started_at=now - timedelta(minutes=15),
                deterministic_scan_id="demo-seed-wave-1",
            )
            wave1_macs = {d.mac for d in wave1.devices if d.mac}
            wave2 = generate_demo_scan(
                config,
                wave=2,
                known_identities=wave1_macs,
                oui_lookup=oui_lookup,
                started_at=now,
                deterministic_scan_id="demo-seed-wave-2",
            )
            reports = [wave1, wave2]
        else:
            reports = [
                generate_demo_scan(
                    config,
                    wave=2,
                    known_identities=known_identities,
                    oui_lookup=oui_lookup,
                )
            ]
    else:
        scanner = NetworkScanner(
            config,
            oui_lookup=oui_lookup,
            known_identities=known_identities,
        )
        reports = [scanner.run_scan(skip_ports=args.skip_ports)]

    final_report = reports[-1]
    indent = None if args.compact else 2
    payload = final_report.model_dump_json(indent=indent)

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload + "\n", encoding="utf-8")

    if args.upload:
        sb_conn = os.getenv("AZURE_SERVICEBUS_CONNECTION_STRING", "").strip()
        use_servicebus = args.transport == "servicebus" or (
            args.transport == "auto" and bool(sb_conn)
        )

        if use_servicebus:
            queue_name = args.servicebus_queue or os.getenv(
                "AZURE_SERVICEBUS_SCAN_QUEUE", "scan-reports"
            )
            for report in reports:
                try:
                    pub = publish_scan_to_servicebus(
                        report,
                        connection_string=sb_conn,
                        queue_name=queue_name,
                    )
                    print(
                        f"Published scan {pub.message_id} to Azure Service Bus queue "
                        f"'{pub.queue_name}' (devices={pub.device_count}).",
                        file=sys.stderr,
                    )
                except ServiceBusPublishError as exc:
                    print(f"Service Bus publish error: {exc}", file=sys.stderr)
                    return 3
        else:
            api_url = args.api_url or os.getenv("PLATFORM_API_URL", "http://localhost:8080")
            api_token = args.api_token or os.getenv("AGENT_API_TOKEN", "")
            if args.wait_for_platform > 0:
                _wait_for_health(api_url, args.wait_for_platform)
            for report in reports:
                try:
                    result = upload_scan_report(report, api_url=api_url, agent_token=api_token)
                    print(
                        f"Uploaded scan {result.external_scan_id} to {api_url} "
                        f"(db_id={result.scan_db_id}, devices={result.devices_processed}, "
                        f"alerts={result.alerts_created}, duplicate={result.duplicate}).",
                        file=sys.stderr,
                    )
                except UploadError as exc:
                    print(f"Upload error: {exc}", file=sys.stderr)
                    return 3

    print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
