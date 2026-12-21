"""Configuration loader for the IoT Sentinel home agent.

Loads settings from an optional JSON config file, local .env file and
environment variables. Immediately enforces SubnetGuard and gentle-scanning
bounds so invalid or unsafe settings fail before any network code runs.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from pydantic import BaseModel, Field, field_validator

from iot_sentinel_agent.subnet_guard import SubnetGuard

DEFAULT_SCAN_PORTS: tuple[int, ...] = (22, 23, 80, 443, 554, 1883, 8080, 8443)
MAX_PORTS_PER_SCAN = 32


class AgentConfig(BaseModel):
    """Runtime configuration with built-in safety constraints."""

    allowed_subnet: str
    agent_id: str = Field(default="home-agent-local", min_length=1, max_length=128)
    demo_mode: bool = False
    scan_ports: tuple[int, ...] = DEFAULT_SCAN_PORTS
    rate_limit_per_sec: float = Field(default=20.0, gt=0.0, le=100.0)
    arp_timeout_seconds: float = Field(default=2.0, ge=0.5, le=10.0)
    mdns_listen_seconds: float = Field(default=3.0, ge=0.0, le=15.0)
    ssdp_listen_seconds: float = Field(default=2.0, ge=0.0, le=10.0)
    port_timeout_seconds: float = Field(default=0.75, ge=0.1, le=5.0)
    scan_output_dir: Path = Path("./scans")

    @field_validator("allowed_subnet")
    @classmethod
    def _validate_subnet(cls, value: str) -> str:
        guard = SubnetGuard(value)
        return str(guard.network)

    @field_validator("scan_ports")
    @classmethod
    def _validate_ports(cls, ports: tuple[int, ...]) -> tuple[int, ...]:
        if len(ports) > MAX_PORTS_PER_SCAN:
            raise ValueError(
                f"Refusing {len(ports)} ports: gentle scan cap is {MAX_PORTS_PER_SCAN} ports."
            )
        unique_sorted = tuple(sorted(set(ports)))
        for port in unique_sorted:
            if not (1 <= port <= 65535):
                raise ValueError(f"Invalid TCP port number: {port}")
        return unique_sorted

    def build_subnet_guard(self) -> SubnetGuard:
        """Create a SubnetGuard bound to this configuration's allowed subnet."""
        return SubnetGuard(self.allowed_subnet)


def _parse_ports(raw: str | list[int] | tuple[int, ...]) -> tuple[int, ...]:
    if isinstance(raw, (list, tuple)):
        return tuple(int(p) for p in raw)
    parts = [part.strip() for part in raw.split(",") if part.strip()]
    return tuple(int(part) for part in parts)


def _parse_bool(raw: str | bool) -> bool:
    if isinstance(raw, bool):
        return raw
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def load_config(
    *,
    env_file: Path | None = None,
    config_file: Path | None = None,
    overrides: dict[str, Any] | None = None,
) -> AgentConfig:
    """Load AgentConfig with precedence: overrides > env vars > config file > defaults."""
    if env_file is not None:
        load_dotenv(dotenv_path=env_file, override=False)
    else:
        # Look for .env in current directory or repo root without failing if absent.
        load_dotenv(override=False)

    merged: dict[str, Any] = {}

    if config_file is not None:
        file_data = json.loads(config_file.read_text(encoding="utf-8"))
        if not isinstance(file_data, dict):
            raise ValueError("Config file must contain a JSON object.")
        merged.update(file_data)

    env_map: dict[str, tuple[str, Any]] = {
        "ALLOWED_SUBNET": ("allowed_subnet", str),
        "AGENT_ID": ("agent_id", str),
        "DEMO_MODE": ("demo_mode", _parse_bool),
        "SCAN_PORTS": ("scan_ports", _parse_ports),
        "SCAN_RATE_LIMIT_PER_SEC": ("rate_limit_per_sec", float),
        "ARP_TIMEOUT_SECONDS": ("arp_timeout_seconds", float),
        "MDNS_LISTEN_SECONDS": ("mdns_listen_seconds", float),
        "SSDP_LISTEN_SECONDS": ("ssdp_listen_seconds", float),
        "PORT_TIMEOUT_SECONDS": ("port_timeout_seconds", float),
        "SCAN_OUTPUT_DIR": ("scan_output_dir", Path),
    }

    for env_key, (field_name, converter) in env_map.items():
        env_val = os.getenv(env_key)
        if env_val is not None and env_val.strip() != "":
            merged[field_name] = converter(env_val)

    if overrides:
        for key, value in overrides.items():
            if value is not None:
                if key == "scan_ports":
                    merged[key] = _parse_ports(value)
                elif key == "demo_mode":
                    merged[key] = _parse_bool(value)
                else:
                    merged[key] = value

    if "scan_ports" in merged and not isinstance(merged["scan_ports"], tuple):
        merged["scan_ports"] = _parse_ports(merged["scan_ports"])

    return AgentConfig(**merged)
