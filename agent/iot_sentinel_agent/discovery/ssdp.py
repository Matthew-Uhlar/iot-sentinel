"""Gentle SSDP / UPnP discovery on the local LAN.

Sends a single standard M-SEARCH multicast packet to 239.255.255.250:1900 and
reads device replies (SERVER, ST, USN and LOCATION headers). Responses are
filtered strictly through SubnetGuard and LOCATION URLs are recorded as
untrusted text without being automatically fetched.
"""

from __future__ import annotations

import socket
import time
from dataclasses import dataclass

from iot_sentinel_agent.subnet_guard import SubnetGuard

SSDP_MULTICAST_GROUP = "239.255.255.250"
SSDP_PORT = 1900


@dataclass(frozen=True)
class SsdpObservation:
    """Single parsed SSDP/UPnP response from a device on the LAN."""

    ip: str
    server: str | None = None
    st: str | None = None
    usn: str | None = None
    location: str | None = None

    def summary(self) -> str:
        """Render a concise text summary for storage as UntrustedText."""
        parts: list[str] = []
        if self.server:
            parts.append(f"server={self.server}")
        if self.st:
            parts.append(f"st={self.st}")
        if self.usn:
            parts.append(f"usn={self.usn}")
        if self.location:
            parts.append(f"location={self.location}")
        return "; ".join(parts)


def parse_ssdp_response(raw_bytes: bytes, source_ip: str) -> SsdpObservation | None:
    """Parse HTTP-like SSDP response headers from a UDP payload."""
    text = raw_bytes.decode("utf-8", errors="replace")
    headers: dict[str, str] = {}
    for line in text.splitlines()[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip().lower()] = value.strip()

    server = headers.get("server") or None
    st = headers.get("st") or None
    usn = headers.get("usn") or None
    location = headers.get("location") or None

    if not any((server, st, usn, location)):
        return None
    return SsdpObservation(
        ip=source_ip,
        server=server,
        st=st,
        usn=usn,
        location=location,
    )


def discover_ssdp(
    subnet_guard: SubnetGuard,
    *,
    listen_seconds: float = 2.0,
) -> tuple[list[SsdpObservation], list[str]]:
    """Send one gentle SSDP M-SEARCH multicast query and collect LAN replies."""
    if listen_seconds <= 0:
        return [], []

    mx = max(1, min(int(listen_seconds), 3))
    msearch = (
        "M-SEARCH * HTTP/1.1\r\n"
        f"HOST: {SSDP_MULTICAST_GROUP}:{SSDP_PORT}\r\n"
        'MAN: "ssdp:discover"\r\n'
        f"MX: {mx}\r\n"
        "ST: ssdp:all\r\n"
        "\r\n"
    ).encode("ascii")

    observations: dict[tuple[str, str], SsdpObservation] = {}
    warnings: list[str] = []

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.settimeout(0.3)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.sendto(msearch, (SSDP_MULTICAST_GROUP, SSDP_PORT))

        deadline = time.monotonic() + listen_seconds
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
            except TimeoutError:
                continue
            source_ip = addr[0]
            if not subnet_guard.is_ip_allowed(source_ip):
                continue
            obs = parse_ssdp_response(data, source_ip)
            if obs is None:
                continue
            dedup_key = (obs.ip, obs.summary())
            observations[dedup_key] = obs
    except OSError as exc:
        warnings.append(f"SSDP discovery encountered a socket error: {exc}")
    finally:
        sock.close()

    return list(observations.values()), warnings
