"""Layer-2 ARP discovery with strict subnet locking and OS ARP-cache fallback.

Why ARP: many phones and IoT devices ignore ICMP pings, whereas every IPv4
device on a local Ethernet or Wi-Fi network must respond to ARP to communicate.
On Windows, Scapy requires Npcap and an Administrator shell. If raw packets are
unavailable, this module falls back to reading the local OS ARP cache and emits
a clear warning so the user knows how to enable full ARP sweeps.
"""

from __future__ import annotations

import platform
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from iot_sentinel_agent.models import normalize_mac
from iot_sentinel_agent.subnet_guard import SubnetGuard

_IGNORED_MACS = frozenset({"00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"})
_IP_AND_MAC_PATTERN = re.compile(
    r"(?P<ip>\b(?:\d{1,3}\.){3}\d{1,3}\b).*?"
    r"(?P<mac>\b(?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2}\b)"
)


@dataclass(frozen=True)
class ArpHost:
    """Single IP/MAC pair observed via ARP sweep or OS ARP cache."""

    ip: str
    mac: str
    source: str


def _pad_mac(raw_mac: str) -> str | None:
    """Handle macOS/BSD single-digit hex octets (e.g. 'a:b:c:1:2:3') and normalize."""
    parts = re.split(r"[:-]", raw_mac.strip())
    if len(parts) != 6:
        return None
    padded = ":".join(part.zfill(2) for part in parts)
    try:
        normalized = normalize_mac(padded)
    except ValueError:
        return None
    if normalized is None or normalized in _IGNORED_MACS:
        return None
    return normalized


def parse_arp_table_output(text: str, subnet_guard: SubnetGuard) -> list[ArpHost]:
    """Parse Windows 'arp -a', macOS 'arp -a', Linux 'ip neigh' or '/proc/net/arp'."""
    hosts_by_ip: dict[str, ArpHost] = {}
    for line in text.splitlines():
        match = _IP_AND_MAC_PATTERN.search(line)
        if not match:
            continue
        ip = match.group("ip")
        if not subnet_guard.is_ip_allowed(ip):
            continue
        mac = _pad_mac(match.group("mac"))
        if mac is None:
            continue
        hosts_by_ip[ip] = ArpHost(ip=ip, mac=mac, source="arp_cache")
    return list(hosts_by_ip.values())


def read_os_arp_cache(subnet_guard: SubnetGuard) -> list[ArpHost]:
    """Read already-known local ARP entries without requiring raw sockets."""
    system = platform.system().lower()
    if system == "linux":
        proc_arp = Path("/proc/net/arp")
        if proc_arp.exists():
            return parse_arp_table_output(proc_arp.read_text(encoding="utf-8"), subnet_guard)

    command = ["arp", "-a"]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []

    return parse_arp_table_output(completed.stdout, subnet_guard)


def arp_sweep(
    subnet_guard: SubnetGuard,
    *,
    timeout: float = 2.0,
    inter: float = 0.01,
) -> tuple[list[ArpHost], list[str]]:
    """Run a gentle Scapy ARP sweep over subnet_guard.network with OS-cache fallback."""
    target_cidr = str(subnet_guard.assert_network_allowed(str(subnet_guard.network)))
    warnings: list[str] = []

    try:
        from scapy.all import ARP, Ether, srp  # type: ignore[import-untyped]

        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target_cidr)
        answered, _ = srp(packet, timeout=timeout, inter=inter, verbose=False)

        hosts_by_ip: dict[str, ArpHost] = {}
        for _, received in answered:
            ip = str(received.psrc)
            if not subnet_guard.is_ip_allowed(ip):
                continue
            mac = _pad_mac(str(received.hwsrc))
            if mac is None:
                continue
            hosts_by_ip[ip] = ArpHost(ip=ip, mac=mac, source="arp")
        return list(hosts_by_ip.values()), warnings
    except Exception as exc:  # noqa: BLE001 - scapy raises varied OS/WinPcap errors
        warnings.append(
            "Scapy ARP sweep unavailable "
            f"({type(exc).__name__}: {exc}). "
            "Falling back to the local OS ARP cache. On Windows, install Npcap "
            "(WinPcap API-compatible mode) and run your terminal as Administrator "
            "for full Layer-2 discovery."
        )
        return read_os_arp_cache(subnet_guard), warnings
