"""Passive mDNS / Bonjour discovery using Zeroconf.

Smart home devices (TVs, speakers, printers, cameras, Apple devices and
HomeKit/Matter accessories) broadcast friendly names and service types on
UDP 5353. Listening passively yields rich identification clues with zero
intrusive traffic.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

from iot_sentinel_agent.subnet_guard import SubnetGuard

COMMON_MDNS_SERVICES: tuple[str, ...] = (
    "_http._tcp.local.",
    "_https._tcp.local.",
    "_ipp._tcp.local.",
    "_ipps._tcp.local.",
    "_printer._tcp.local.",
    "_airplay._tcp.local.",
    "_raop._tcp.local.",
    "_googlecast._tcp.local.",
    "_hap._tcp.local.",
    "_homekit._tcp.local.",
    "_matter._tcp.local.",
    "_ssh._tcp.local.",
    "_smb._tcp.local.",
    "_rtsp._tcp.local.",
    "_mqtt._tcp.local.",
    "_esphomelib._tcp.local.",
    "_spotify-connect._tcp.local.",
)


@dataclass
class MdnsObservation:
    """mDNS hostnames and advertised services seen for a single IP."""

    ip: str
    hostnames: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)


def record_mdns_service_info(
    observations: dict[str, MdnsObservation],
    *,
    addresses: list[str],
    server: str | None,
    service_type: str,
    service_name: str,
    subnet_guard: SubnetGuard,
) -> None:
    """Merge a single resolved mDNS service record into observations if inside subnet."""
    clean_hostname = server.rstrip(".") if server else None
    clean_service = f"{service_name.rstrip('.')} ({service_type.rstrip('.')})"

    for ip in addresses:
        if not subnet_guard.is_ip_allowed(ip):
            continue
        obs = observations.setdefault(ip, MdnsObservation(ip=ip))
        if clean_hostname and clean_hostname not in obs.hostnames:
            obs.hostnames.append(clean_hostname)
        if clean_service not in obs.services:
            obs.services.append(clean_service)


def discover_mdns(
    subnet_guard: SubnetGuard,
    *,
    listen_seconds: float = 3.0,
    service_types: tuple[str, ...] = COMMON_MDNS_SERVICES,
) -> tuple[list[MdnsObservation], list[str]]:
    """Listen passively for mDNS announcements on the local LAN."""
    if listen_seconds <= 0:
        return [], []

    warnings: list[str] = []
    observations: dict[str, MdnsObservation] = {}
    lock = threading.Lock()

    try:
        from zeroconf import ServiceBrowser, ServiceListener, Zeroconf
    except ImportError as exc:
        warnings.append(f"mDNS discovery skipped (zeroconf unavailable: {exc}).")
        return [], warnings

    class _Listener(ServiceListener):
        def add_service(self, zc: Zeroconf, type_: str, name: str) -> None:
            self._handle(zc, type_, name)

        def update_service(self, zc: Zeroconf, type_: str, name: str) -> None:
            self._handle(zc, type_, name)

        def remove_service(self, zc: Zeroconf, type_: str, name: str) -> None:
            return None

        def _handle(self, zc: Zeroconf, type_: str, name: str) -> None:
            info = zc.get_service_info(type_, name, timeout=500)
            if info is None:
                return
            addresses = info.parsed_addresses()
            with lock:
                record_mdns_service_info(
                    observations,
                    addresses=addresses,
                    server=info.server,
                    service_type=type_,
                    service_name=name,
                    subnet_guard=subnet_guard,
                )

    zc: Zeroconf | None = None
    try:
        zc = Zeroconf()
        listener = _Listener()
        ServiceBrowser(zc, list(service_types), listener)
        time.sleep(listen_seconds)
    except OSError as exc:
        warnings.append(f"mDNS discovery encountered a socket error: {exc}")
    finally:
        if zc is not None:
            zc.close()

    with lock:
        return list(observations.values()), warnings
