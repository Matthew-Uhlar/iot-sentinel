#!/usr/bin/env python3
"""Reusable Phase 8 HTTP ingestion benchmark for IoT Sentinel.

Generates a synthetic 220-device scan report inside 192.168.1.0/24, uploads it to
POST /api/scans and reports end-to-end latency and throughput.

Example:
    python3 infra/scripts/load-test-200.py --api-url http://localhost:8080 --token replace-with-local-dev-token
"""

from __future__ import annotations

import argparse
import time
import uuid
from datetime import datetime, timezone

import requests


def build_payload(device_count: int) -> dict:
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    devices = []
    for i in range(1, device_count + 1):
        octet = 10 + i
        risky = (i % 10 == 0)
        devices.append(
            {
                "ip": f"192.168.1.{octet}",
                "mac": f"02:AA:BB:CC:{(i >> 8) & 0xFF:02X}:{i & 0xFF:02X}",
                "vendor": "Synthetic Load Corp",
                "mac_randomized": True,
                "device_type": "camera" if risky else "smart_plug",
                "type_confidence": 0.85,
                "fingerprint_reasons": ["Synthetic load-test fixture"],
                "hostnames": [
                    {"value": f"load-dev-{i}.lan", "source": "mdns", "untrusted": True}
                ],
                "open_ports": (
                    [{"port": 23, "protocol": "tcp", "state": "open", "service_guess": "telnet"}]
                    if risky
                    else [{"port": 443, "protocol": "tcp", "state": "open", "service_guess": "https"}]
                ),
                "risk_score": 60 if risky else 10,
                "risk_level": "high" if risky else "low",
                "findings": (
                    [
                        {
                            "rule_id": "telnet_open",
                            "severity": "high",
                            "points": 35,
                            "title": "Unencrypted Telnet service is exposed",
                            "detail": "Port 23 accepts cleartext logins.",
                            "recommendation": "Disable Telnet or isolate the device.",
                            "evidence": {"port": 23},
                        }
                    ]
                    if risky
                    else []
                ),
            }
        )
    return {
        "schema_version": "1.0",
        "scan_id": f"load-bench-{uuid.uuid4()}",
        "agent_id": "load-test-cli",
        "allowed_subnet": "192.168.1.0/24",
        "demo_mode": True,
        "started_at": now,
        "finished_at": now,
        "device_count": device_count,
        "warnings": [],
        "devices": devices,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark IoT Sentinel scan ingestion with 200+ synthetic devices.")
    parser.add_argument("--api-url", default="http://localhost:8080")
    parser.add_argument("--token", default="replace-with-local-dev-token")
    parser.add_argument("--devices", type=int, default=220)
    args = parser.parse_args()

    if not (1 <= args.devices <= 240):
        raise SystemExit("--devices must be between 1 and 240 to stay within 192.168.1.0/24.")

    payload = build_payload(args.devices)
    url = f"{args.api_url.rstrip('/')}/api/scans"
    t0 = time.perf_counter()
    resp = requests.post(
        url,
        headers={"X-Agent-Token": args.token, "Content-Type": "application/json"},
        json=payload,
        timeout=30,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    resp.raise_for_status()
    throughput = args.devices / max(0.001, elapsed_ms / 1000.0)
    print(f"Ingested {args.devices} devices in {elapsed_ms:.1f} ms ({throughput:.1f} devices/sec): {resp.json()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
