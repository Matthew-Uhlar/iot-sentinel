"""Validated data models for IoT Sentinel scan reports.

All text originating from network devices (hostnames, mDNS records, SSDP
headers, TCP banners and HTTP titles) is wrapped in UntrustedText with
control characters stripped and length bounded to defend downstream code
and AI models against malformed input and prompt injection.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

MAX_UNTRUSTED_TEXT_LENGTH = 512
_MAC_PATTERN = re.compile(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")

DeviceType = Literal[
    "camera",
    "tv",
    "printer",
    "phone",
    "laptop",
    "desktop",
    "smart_plug",
    "router",
    "smart_speaker",
    "iot_hub",
    "unknown",
]

FindingSeverity = Literal["low", "medium", "high"]
RiskLevel = Literal["low", "medium", "high", "critical"]


def sanitize_untrusted_text(raw: str, max_length: int = MAX_UNTRUSTED_TEXT_LENGTH) -> str:
    """Strip control characters, collapse whitespace and cap string length."""
    cleaned = "".join(ch if ch.isprintable() else " " for ch in raw)
    collapsed = " ".join(cleaned.split())
    if len(collapsed) > max_length:
        return collapsed[: max_length - 3].rstrip() + "..."
    return collapsed


def normalize_mac(mac: str | None) -> str | None:
    """Normalize a MAC address to uppercase colon-separated format (AA:BB:CC:DD:EE:FF)."""
    if mac is None:
        return None
    stripped = mac.strip().replace("-", ":").upper()
    if not stripped:
        return None
    if not _MAC_PATTERN.match(stripped):
        raise ValueError(f"Invalid MAC address format: '{mac}'")
    return stripped


class UntrustedText(BaseModel):
    """Explicit wrapper for device-supplied strings treated as untrusted input."""

    model_config = ConfigDict(frozen=True)

    value: str = Field(..., min_length=1, max_length=MAX_UNTRUSTED_TEXT_LENGTH)
    source: str = Field(..., min_length=1, max_length=64)
    untrusted: Literal[True] = True

    @field_validator("value", mode="before")
    @classmethod
    def _clean_value(cls, value: object) -> str:
        if not isinstance(value, str):
            raise TypeError("UntrustedText value must be a string.")
        cleaned = sanitize_untrusted_text(value)
        if not cleaned:
            raise ValueError("UntrustedText value cannot be blank after sanitization.")
        return cleaned


class PortObservation(BaseModel):
    """Read-only observation for a single open TCP port on a discovered device."""

    port: int = Field(..., ge=1, le=65535)
    protocol: Literal["tcp"] = "tcp"
    state: Literal["open"] = "open"
    service_guess: str = Field(..., min_length=1, max_length=64)
    banner: UntrustedText | None = None
    http_title: UntrustedText | None = None


class RiskFinding(BaseModel):
    """Deterministic security finding produced by a rule in Phase 2."""

    rule_id: str = Field(..., min_length=1, max_length=64)
    severity: FindingSeverity
    points: int = Field(..., ge=0, le=100)
    title: str = Field(..., min_length=1, max_length=160)
    detail: str = Field(..., min_length=1, max_length=512)
    evidence: dict[str, Any] = Field(default_factory=dict)
    recommendation: str = Field(..., min_length=1, max_length=512)
    created_by: Literal["rule", "agent"] = "rule"


class ScanAlert(BaseModel):
    """Top-level alert emitted when a new device or high-risk condition is detected."""

    device_ip: str
    device_mac: str | None = None
    kind: Literal["new_device", "high_risk"]
    message: str = Field(..., min_length=1, max_length=256)


class DeviceRecord(BaseModel):
    """Merged discovery, fingerprinting and risk observations for one LAN device."""

    ip: str
    mac: str | None = None
    vendor: str | None = None
    mac_randomized: bool = False
    device_type: DeviceType = "unknown"
    type_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    fingerprint_reasons: list[str] = Field(default_factory=list)
    software_hints: list[UntrustedText] = Field(default_factory=list)
    risk_score: int = Field(default=0, ge=0, le=100)
    risk_level: RiskLevel = "low"
    is_new_device: bool = False
    findings: list[RiskFinding] = Field(default_factory=list)
    hostnames: list[UntrustedText] = Field(default_factory=list)
    mdns_services: list[UntrustedText] = Field(default_factory=list)
    ssdp_info: list[UntrustedText] = Field(default_factory=list)
    discovery_sources: list[str] = Field(default_factory=list)
    open_ports: list[PortObservation] = Field(default_factory=list)

    @field_validator("mac", mode="before")
    @classmethod
    def _validate_mac(cls, value: str | None) -> str | None:
        return normalize_mac(value)


class ScanReport(BaseModel):
    """Top-level JSON scan report emitted by the local home agent."""

    schema_version: Literal["1.0"] = "1.0"
    scan_id: str = Field(default_factory=lambda: str(uuid4()))
    agent_id: str = Field(..., min_length=1, max_length=128)
    allowed_subnet: str
    demo_mode: bool = False
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    device_count: int = Field(default=0, ge=0)
    warnings: list[str] = Field(default_factory=list)
    alerts: list[ScanAlert] = Field(default_factory=list)
    devices: list[DeviceRecord] = Field(default_factory=list)

    @model_validator(mode="after")
    def _sync_device_count_and_timestamps(self) -> ScanReport:
        self.device_count = len(self.devices)
        if self.finished_at < self.started_at:
            raise ValueError("finished_at cannot be earlier than started_at.")
        return self
