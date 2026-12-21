"""End-to-end scan orchestrator (Phases 1 and 2).

Combines ARP discovery, passive mDNS listening, SSDP/UPnP discovery, optional
local reverse DNS lookup, gentle rate-limited TCP port probing, IEEE OUI vendor
lookup, evidence-based device fingerprinting and deterministic risk scoring into
a single validated ScanReport.
"""

from __future__ import annotations

import ipaddress
import json
import socket
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from pathlib import Path

from iot_sentinel_agent.config import AgentConfig
from iot_sentinel_agent.discovery.arp import ArpHost, arp_sweep
from iot_sentinel_agent.discovery.mdns import MdnsObservation, discover_mdns
from iot_sentinel_agent.discovery.ssdp import SsdpObservation, discover_ssdp
from iot_sentinel_agent.fingerprint import classify_device
from iot_sentinel_agent.models import (
    DeviceRecord,
    PortObservation,
    ScanAlert,
    ScanReport,
    UntrustedText,
    normalize_mac,
)
from iot_sentinel_agent.oui import OuiLookup
from iot_sentinel_agent.port_scanner import scan_device_ports
from iot_sentinel_agent.rate_limiter import RateLimiter
from iot_sentinel_agent.risk import evaluate_device_risk
from iot_sentinel_agent.subnet_guard import SubnetGuard

ArpFn = Callable[[SubnetGuard, float], tuple[list[ArpHost], list[str]]]
MdnsFn = Callable[[SubnetGuard, float], tuple[list[MdnsObservation], list[str]]]
SsdpFn = Callable[[SubnetGuard, float], tuple[list[SsdpObservation], list[str]]]
PortScanFn = Callable[
    [str, Sequence[int], SubnetGuard, RateLimiter, float],
    list[PortObservation],
]
ReverseDnsFn = Callable[[str], str | None]


def _default_arp(guard: SubnetGuard, timeout: float) -> tuple[list[ArpHost], list[str]]:
    return arp_sweep(guard, timeout=timeout)


def _default_mdns(
    guard: SubnetGuard, listen_seconds: float
) -> tuple[list[MdnsObservation], list[str]]:
    return discover_mdns(guard, listen_seconds=listen_seconds)


def _default_ssdp(
    guard: SubnetGuard, listen_seconds: float
) -> tuple[list[SsdpObservation], list[str]]:
    return discover_ssdp(guard, listen_seconds=listen_seconds)


def _default_port_scan(
    ip: str,
    ports: Sequence[int],
    guard: SubnetGuard,
    rate_limiter: RateLimiter,
    timeout: float,
) -> list[PortObservation]:
    return scan_device_ports(
        ip,
        ports,
        subnet_guard=guard,
        rate_limiter=rate_limiter,
        timeout=timeout,
    )


def _default_reverse_dns(ip: str) -> str | None:
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
    except (OSError, socket.herror, socket.gaierror):
        return None
    return hostname.rstrip(".") if hostname and hostname != ip else None


def load_baseline_identities(path: Path) -> set[str]:
    """Load previously seen device MACs (or IPs when MAC is missing) from a prior scan JSON."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    devices = raw.get("devices", []) if isinstance(raw, dict) else []
    identities: set[str] = set()
    for item in devices:
        if not isinstance(item, dict):
            continue
        mac = item.get("mac")
        if isinstance(mac, str) and mac.strip():
            try:
                normalized = normalize_mac(mac)
            except ValueError:
                normalized = None
            if normalized:
                identities.add(normalized)
                continue
        ip = item.get("ip")
        if isinstance(ip, str) and ip.strip():
            identities.add(ip.strip())
    return identities


def _append_unique_text(target: list[UntrustedText], candidate: UntrustedText) -> None:
    if all(existing.value != candidate.value for existing in target):
        target.append(candidate)


def _append_unique_str(target: list[str], value: str) -> None:
    if value not in target:
        target.append(value)


class NetworkScanner:
    """Coordinates read-only home LAN discovery, fingerprinting and risk scoring."""

    def __init__(
        self,
        config: AgentConfig,
        *,
        arp_fn: ArpFn | None = None,
        mdns_fn: MdnsFn | None = None,
        ssdp_fn: SsdpFn | None = None,
        port_scan_fn: PortScanFn | None = None,
        reverse_dns_fn: ReverseDnsFn | None = None,
        rate_limiter: RateLimiter | None = None,
        oui_lookup: OuiLookup | None = None,
        known_identities: set[str] | None = None,
    ) -> None:
        self.config = config
        self.subnet_guard = config.build_subnet_guard()
        self.rate_limiter = rate_limiter or RateLimiter(config.rate_limit_per_sec)
        self.oui_lookup = oui_lookup or OuiLookup()
        self.known_identities = known_identities
        self._arp_fn = arp_fn or _default_arp
        self._mdns_fn = mdns_fn or _default_mdns
        self._ssdp_fn = ssdp_fn or _default_ssdp
        self._port_scan_fn = port_scan_fn or _default_port_scan
        self._reverse_dns_fn = reverse_dns_fn or _default_reverse_dns

    def enrich_device(self, record: DeviceRecord) -> list[ScanAlert]:
        """Apply OUI lookup, fingerprinting and deterministic risk scoring to one device."""
        oui = self.oui_lookup.lookup(record.mac)
        record.vendor = oui.vendor
        record.mac_randomized = oui.is_randomized

        fp = classify_device(
            record,
            vendor=record.vendor,
            is_randomized_mac=record.mac_randomized,
        )
        record.device_type = fp.device_type
        record.type_confidence = fp.confidence
        record.fingerprint_reasons = fp.reasons
        record.software_hints = fp.software_hints

        assessment = evaluate_device_risk(
            record,
            known_identities=self.known_identities,
        )
        record.risk_score = assessment.risk_score
        record.risk_level = assessment.risk_level
        record.is_new_device = assessment.is_new_device
        record.findings = assessment.findings

        device_alerts: list[ScanAlert] = []
        for message in assessment.alerts:
            device_alerts.append(
                ScanAlert(
                    device_ip=record.ip,
                    device_mac=record.mac,
                    kind="new_device",
                    message=message,
                )
            )
        if record.risk_level in ("high", "critical"):
            device_alerts.append(
                ScanAlert(
                    device_ip=record.ip,
                    device_mac=record.mac,
                    kind="high_risk",
                    message=(
                        f"{record.risk_level.capitalize()} risk device {record.ip} "
                        f"(type={record.device_type}, score={record.risk_score})"
                    ),
                )
            )
        return device_alerts

    def run_scan(self, *, skip_ports: bool = False) -> ScanReport:
        """Execute a complete subnet-locked discovery and scoring pass."""
        started_at = datetime.now(timezone.utc)
        warnings: list[str] = []
        alerts: list[ScanAlert] = []
        devices_by_ip: dict[str, DeviceRecord] = {}

        def get_or_create(ip: str) -> DeviceRecord | None:
            if not self.subnet_guard.is_ip_allowed(ip):
                return None
            return devices_by_ip.setdefault(ip, DeviceRecord(ip=ip))

        # 1. Layer-2 ARP discovery (or OS ARP-cache fallback)
        arp_hosts, arp_warnings = self._arp_fn(
            self.subnet_guard, self.config.arp_timeout_seconds
        )
        warnings.extend(arp_warnings)
        for host in arp_hosts:
            record = get_or_create(host.ip)
            if record is None:
                continue
            if record.mac is None:
                record.mac = host.mac
            _append_unique_str(record.discovery_sources, host.source)

        # 2. Passive mDNS / Bonjour discovery
        mdns_items, mdns_warnings = self._mdns_fn(
            self.subnet_guard, self.config.mdns_listen_seconds
        )
        warnings.extend(mdns_warnings)
        for obs in mdns_items:
            record = get_or_create(obs.ip)
            if record is None:
                continue
            _append_unique_str(record.discovery_sources, "mdns")
            for hostname in obs.hostnames:
                try:
                    _append_unique_text(
                        record.hostnames,
                        UntrustedText(value=hostname, source="mdns"),
                    )
                except ValueError:
                    pass
            for service in obs.services:
                try:
                    _append_unique_text(
                        record.mdns_services,
                        UntrustedText(value=service, source="mdns"),
                    )
                except ValueError:
                    pass

        # 3. Gentle SSDP / UPnP discovery
        ssdp_items, ssdp_warnings = self._ssdp_fn(
            self.subnet_guard, self.config.ssdp_listen_seconds
        )
        warnings.extend(ssdp_warnings)
        for obs in ssdp_items:
            record = get_or_create(obs.ip)
            if record is None:
                continue
            _append_unique_str(record.discovery_sources, "ssdp")
            summary = obs.summary()
            if summary:
                try:
                    _append_unique_text(
                        record.ssdp_info,
                        UntrustedText(value=summary, source="ssdp"),
                    )
                except ValueError:
                    pass

        # 4. Local reverse DNS, gentle port checks and fingerprinting/risk enrichment
        sorted_ips = sorted(devices_by_ip.keys(), key=ipaddress.IPv4Address)
        for ip in sorted_ips:
            record = devices_by_ip[ip]
            rdns_name = self._reverse_dns_fn(ip)
            if rdns_name:
                try:
                    _append_unique_text(
                        record.hostnames,
                        UntrustedText(value=rdns_name, source="reverse_dns"),
                    )
                except ValueError:
                    pass

            if not skip_ports and self.config.scan_ports:
                record.open_ports = self._port_scan_fn(
                    ip,
                    self.config.scan_ports,
                    self.subnet_guard,
                    self.rate_limiter,
                    self.config.port_timeout_seconds,
                )

            alerts.extend(self.enrich_device(record))

        finished_at = datetime.now(timezone.utc)
        sorted_devices = [devices_by_ip[ip] for ip in sorted_ips]

        return ScanReport(
            agent_id=self.config.agent_id,
            allowed_subnet=str(self.subnet_guard.network),
            demo_mode=False,
            started_at=started_at,
            finished_at=finished_at,
            warnings=warnings,
            alerts=alerts,
            devices=sorted_devices,
        )
