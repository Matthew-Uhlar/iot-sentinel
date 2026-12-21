"""Deterministic simulated home network generator for Demo Mode (Phase 4).

Generates 25 realistic synthetic home devices inside the configured allowed
subnet (default 192.168.1.0/24) with deterministic synthetic MACs (combining
public IEEE vendor OUIs with SHA-256-derived NIC bytes, or locally administered
randomized MACs) and planted security problems. Never touches real network
sockets or real home data.
"""

from __future__ import annotations

import hashlib
import ipaddress
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import uuid5, NAMESPACE_DNS

from iot_sentinel_agent.config import AgentConfig
from iot_sentinel_agent.models import (
    DeviceRecord,
    PortObservation,
    ScanReport,
    UntrustedText,
)
from iot_sentinel_agent.oui import OuiLookup
from iot_sentinel_agent.scanner import NetworkScanner


def _synthetic_mac(oui_prefix: str, seed_name: str) -> str:
    """Create a deterministic, 100% synthetic MAC address from a public OUI and device seed."""
    digest = hashlib.sha256(f"iot-sentinel-demo:{seed_name}".encode("utf-8")).digest()
    return f"{oui_prefix.upper()}:{digest[0]:02X}:{digest[1]:02X}:{digest[2]:02X}"


def _demo_ip(network: ipaddress.IPv4Network, host_offset: int) -> str:
    """Compute a valid host IP inside the configured allowed subnet."""
    max_offset = max(1, network.num_addresses - 2)
    bounded = ((host_offset - 1) % max_offset) + 1
    return str(ipaddress.IPv4Address(int(network.network_address) + bounded))


@dataclass(frozen=True)
class _DemoDeviceSpec:
    seed_id: str
    host_offset: int
    oui_prefix: str
    hostnames: tuple[tuple[str, str], ...] = ()
    mdns_services: tuple[str, ...] = ()
    ssdp_info: tuple[str, ...] = ()
    discovery_sources: tuple[str, ...] = ("arp",)
    open_ports: tuple[dict, ...] = ()
    wave: int = 1  # wave=1 appears in baseline scan; wave=2 appears in follow-up scan


# 25 realistic synthetic devices (23 in wave 1 baseline + 2 overnight arrivals in wave 2).
# Public IEEE OUIs used for realism:
#   00:1A:2B (Ayecom/embedded), 24:0A:C4 (Espressif), B8:27:EB (Raspberry Pi),
#   D4:9D:C0 (Samsung), E8:9C:25 (ASUSTek), 00:17:C8 (Kyocera/printer),
#   00:0E:58 (Sonos), 00:17:88 (Philips Hue / Signify), 3C:22:FB (Apple),
#   18:B4:30 (Nest/Google), 00:1B:63 (Apple), 50:C7:BF (TP-Link),
#   02:A0:01 / C6:D0:01 (locally administered / randomized MACs).
_DEMO_FLEET: tuple[_DemoDeviceSpec, ...] = (
    # --- Planted security problems (wave 1) ---
    _DemoDeviceSpec(
        seed_id="home-router",
        host_offset=1,
        oui_prefix="50:C7:BF",
        hostnames=(("Home-Router.lan", "reverse_dns"),),
        ssdp_info=(
            "server=Linux/3.10 UPnP/1.0 MiniUPnPd/1.9; st=urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        ),
        discovery_sources=("arp", "ssdp"),
        open_ports=(
            {
                "port": 80,
                "service_guess": "http",
                "banner": ("RomPager/4.07 UPnP/1.0", "http_server_header"),
                "http_title": ("Home Router Admin Portal", "http_title"),
            },
            {
                "port": 443,
                "service_guess": "https",
                "banner": ("RomPager/4.07 UPnP/1.0", "http_server_header"),
            },
        ),
    ),
    _DemoDeviceSpec(
        seed_id="front-door-camera",
        host_offset=42,
        oui_prefix="00:1A:2B",
        hostnames=(("Front-Door-Camera.local", "mdns"),),
        mdns_services=("Front Door Camera (_rtsp._tcp.local)",),
        discovery_sources=("arp", "mdns"),
        open_ports=(
            {
                "port": 23,
                "service_guess": "telnet",
                "banner": ("BusyBox v1.21.1 FrontCam login:", "tcp_banner"),
            },
            {
                "port": 80,
                "service_guess": "http",
                "banner": ("Boa/0.94.14rc21", "http_server_header"),
                "http_title": ("IP Camera Admin Login", "http_title"),
            },
            {"port": 554, "service_guess": "rtsp"},
        ),
    ),
    _DemoDeviceSpec(
        seed_id="garage-camera",
        host_offset=43,
        oui_prefix="00:1A:2B",
        hostnames=(("Garage-Cam.local", "mdns"),),
        mdns_services=("Garage Cam (_rtsp._tcp.local)",),
        discovery_sources=("arp", "mdns"),
        open_ports=(
            {
                "port": 23,
                "service_guess": "telnet",
                "banner": ("BusyBox v1.24.2 login:", "tcp_banner"),
            },
            {"port": 554, "service_guess": "rtsp"},
        ),
    ),
    _DemoDeviceSpec(
        seed_id="nursery-baby-monitor",
        host_offset=44,
        oui_prefix="24:0A:C4",
        hostnames=(("Baby-Monitor-Cam.lan", "reverse_dns"),),
        discovery_sources=("arp",),
        open_ports=(
            {
                "port": 8080,
                "service_guess": "http-alt",
                "banner": ("GoAhead-Webs/2.5.0", "http_server_header"),
                "http_title": ("BabyCam Web Management", "http_title"),
            },
            {"port": 554, "service_guess": "rtsp"},
        ),
    ),
    _DemoDeviceSpec(
        seed_id="living-room-tv",
        host_offset=18,
        oui_prefix="D4:9D:C0",
        hostnames=(("Living-Room-TV.local", "mdns"),),
        mdns_services=("Living Room TV (_airplay._tcp.local)",),
        ssdp_info=(
            "server=Linux/4.9 UPnP/1.0 SmartTV/2.4; st=urn:dial-multiscreen-org:service:dial:1",
        ),
        discovery_sources=("arp", "mdns", "ssdp"),
    ),
    _DemoDeviceSpec(
        seed_id="bedroom-roku-tv",
        host_offset=19,
        oui_prefix="D4:9D:C0",
        hostnames=(("Bedroom-Roku-TV.local", "mdns"),),
        ssdp_info=("server=Roku/12.5.0 UPnP/1.0 Roku/12.5.0; st=roku:ecp",),
        discovery_sources=("arp", "ssdp"),
        open_ports=({"port": 8080, "service_guess": "http-alt"},),
    ),
    _DemoDeviceSpec(
        seed_id="kitchen-smart-plug",
        host_offset=60,
        oui_prefix="24:0A:C4",
        hostnames=(("Kitchen-Smart-Plug.lan", "reverse_dns"),),
        mdns_services=("Kitchen Plug (_esphomelib._tcp.local)",),
        discovery_sources=("arp", "mdns"),
        open_ports=({"port": 1883, "service_guess": "mqtt"},),
    ),
    _DemoDeviceSpec(
        seed_id="porch-smart-plug",
        host_offset=61,
        oui_prefix="24:0A:C4",
        hostnames=(("Porch-Smart-Plug.lan", "reverse_dns"),),
        discovery_sources=("arp",),
        open_ports=(
            {
                "port": 80,
                "service_guess": "http",
                "http_title": ("Tasmota Smart Plug Admin", "http_title"),
            },
        ),
    ),
    _DemoDeviceSpec(
        seed_id="office-nas-hub",
        host_offset=50,
        oui_prefix="B8:27:EB",
        hostnames=(("HomeAssistant-Hub.local", "mdns"),),
        mdns_services=("Home Assistant (_http._tcp.local)",),
        discovery_sources=("arp", "mdns"),
        open_ports=(
            {
                "port": 22,
                "service_guess": "ssh",
                "banner": ("SSH-2.0-OpenSSH_8.9p1", "tcp_banner"),
            },
            {
                "port": 8080,
                "service_guess": "http-alt",
                "banner": ("lighttpd/1.4.59", "http_server_header"),
                "http_title": ("Home Assistant Setup", "http_title"),
            },
        ),
    ),
    _DemoDeviceSpec(
        seed_id="unlabeled-legacy-device",
        host_offset=190,
        oui_prefix="C6:D0:01",
        discovery_sources=("arp",),
    ),
    # --- Clean low-risk household devices (wave 1) ---
    _DemoDeviceSpec(
        seed_id="study-desktop-pc",
        host_offset=100,
        oui_prefix="E8:9C:25",
        hostnames=(("Study-Desktop-PC.lan", "reverse_dns"),),
        discovery_sources=("arp",),
    ),
    _DemoDeviceSpec(
        seed_id="macbook-pro",
        host_offset=101,
        oui_prefix="3C:22:FB",
        hostnames=(("Alex-MacBook-Pro.local", "mdns"),),
        mdns_services=("Alex MacBook (_smb._tcp.local)",),
        discovery_sources=("arp", "mdns"),
    ),
    _DemoDeviceSpec(
        seed_id="work-thinkpad",
        host_offset=102,
        oui_prefix="E8:9C:25",
        hostnames=(("Work-ThinkPad.lan", "reverse_dns"),),
        discovery_sources=("arp",),
    ),
    _DemoDeviceSpec(
        seed_id="office-printer",
        host_offset=33,
        oui_prefix="00:17:C8",
        hostnames=(("Office-LaserJet.local", "mdns"),),
        mdns_services=("Office LaserJet (_ipp._tcp.local)",),
        discovery_sources=("arp", "mdns"),
        open_ports=(
            {
                "port": 443,
                "service_guess": "https",
                "http_title": ("Printer Embedded Web Server", "http_title"),
            },
        ),
    ),
    _DemoDeviceSpec(
        seed_id="basement-printer",
        host_offset=34,
        oui_prefix="00:17:C8",
        hostnames=(("Basement-Epson-Printer.local", "mdns"),),
        mdns_services=("Basement Printer (_ipps._tcp.local)",),
        discovery_sources=("arp", "mdns"),
    ),
    _DemoDeviceSpec(
        seed_id="alex-iphone",
        host_offset=110,
        oui_prefix="02:A0:01",
        hostnames=(("Alex-iPhone.local", "mdns"),),
        discovery_sources=("arp", "mdns"),
    ),
    _DemoDeviceSpec(
        seed_id="sam-galaxy-phone",
        host_offset=111,
        oui_prefix="D4:9D:C0",
        hostnames=(("Sam-Galaxy.lan", "reverse_dns"),),
        discovery_sources=("arp",),
    ),
    _DemoDeviceSpec(
        seed_id="guest-ipad",
        host_offset=112,
        oui_prefix="02:A0:02",
        hostnames=(("Family-iPad.local", "mdns"),),
        discovery_sources=("arp", "mdns"),
    ),
    _DemoDeviceSpec(
        seed_id="living-room-sonos",
        host_offset=70,
        oui_prefix="00:0E:58",
        hostnames=(("Living-Room-Sonos.local", "mdns"),),
        mdns_services=("Sonos Beam (_spotify-connect._tcp.local)",),
        discovery_sources=("arp", "mdns"),
    ),
    _DemoDeviceSpec(
        seed_id="kitchen-homepod",
        host_offset=71,
        oui_prefix="00:1B:63",
        hostnames=(("Kitchen-HomePod.local", "mdns"),),
        mdns_services=("Kitchen HomePod (_raop._tcp.local)",),
        discovery_sources=("arp", "mdns"),
    ),
    _DemoDeviceSpec(
        seed_id="philips-hue-bridge",
        host_offset=80,
        oui_prefix="00:17:88",
        hostnames=(("Philips-Hue-Bridge.local", "mdns"),),
        mdns_services=("Philips Hue (_hap._tcp.local)",),
        discovery_sources=("arp", "mdns"),
        open_ports=({"port": 443, "service_guess": "https"},),
    ),
    _DemoDeviceSpec(
        seed_id="raspberry-pi-lab",
        host_offset=81,
        oui_prefix="B8:27:EB",
        hostnames=(("RaspberryPi-Lab.local", "mdns"),),
        mdns_services=("RaspberryPi (_ssh._tcp.local)",),
        discovery_sources=("arp", "mdns"),
        open_ports=({"port": 22, "service_guess": "ssh"},),
    ),
    _DemoDeviceSpec(
        seed_id="patio-smart-plug",
        host_offset=62,
        oui_prefix="24:0A:C4",
        hostnames=(("Patio-Smart-Plug.lan", "reverse_dns"),),
        mdns_services=("Patio Plug (_esphomelib._tcp.local)",),
        discovery_sources=("arp", "mdns"),
    ),
    # --- Overnight arrivals (wave 2) that trigger new_device alerts in two-step demo ---
    _DemoDeviceSpec(
        seed_id="overnight-unknown-guest",
        host_offset=221,
        oui_prefix="C6:D0:02",
        discovery_sources=("arp",),
        wave=2,
    ),
    _DemoDeviceSpec(
        seed_id="overnight-rogue-camera",
        host_offset=222,
        oui_prefix="00:1A:2B",
        hostnames=(("Backyard-IPCam.lan", "reverse_dns"),),
        discovery_sources=("arp",),
        open_ports=(
            {
                "port": 23,
                "service_guess": "telnet",
                "banner": ("BusyBox v1.20.0 login:", "tcp_banner"),
            },
            {"port": 554, "service_guess": "rtsp"},
        ),
        wave=2,
    ),
)


def _build_device_record(
    spec: _DemoDeviceSpec, network: ipaddress.IPv4Network
) -> DeviceRecord:
    ports: list[PortObservation] = []
    for raw_port in spec.open_ports:
        banner_spec = raw_port.get("banner")
        title_spec = raw_port.get("http_title")
        ports.append(
            PortObservation(
                port=int(raw_port["port"]),
                service_guess=str(raw_port["service_guess"]),
                banner=(
                    UntrustedText(value=banner_spec[0], source=banner_spec[1])
                    if banner_spec
                    else None
                ),
                http_title=(
                    UntrustedText(value=title_spec[0], source=title_spec[1])
                    if title_spec
                    else None
                ),
            )
        )

    return DeviceRecord(
        ip=_demo_ip(network, spec.host_offset),
        mac=_synthetic_mac(spec.oui_prefix, spec.seed_id),
        hostnames=[
            UntrustedText(value=val, source=src) for val, src in spec.hostnames
        ],
        mdns_services=[
            UntrustedText(value=svc, source="mdns") for svc in spec.mdns_services
        ],
        ssdp_info=[
            UntrustedText(value=info, source="ssdp") for info in spec.ssdp_info
        ],
        discovery_sources=list(spec.discovery_sources),
        open_ports=ports,
    )


def generate_demo_scan(
    config: AgentConfig,
    *,
    wave: int = 2,
    known_identities: set[str] | None = None,
    oui_lookup: OuiLookup | None = None,
    started_at: datetime | None = None,
    deterministic_scan_id: str | None = None,
) -> ScanReport:
    """Generate a validated, fingerprinted and risk-scored synthetic ScanReport.

    Args:
        config: AgentConfig whose allowed_subnet defines the synthetic IP block.
        wave: 1 for baseline 23 devices; 2 for all 25 devices including overnight arrivals.
        known_identities: Optional baseline MACs for new-device detection.
        oui_lookup: Optional OuiLookup instance.
        started_at: Optional UTC timestamp for deterministic testing.
        deterministic_scan_id: Optional fixed UUID string for repeatable demo seeding.
    """
    guard = config.build_subnet_guard()
    scanner = NetworkScanner(
        config,
        oui_lookup=oui_lookup or OuiLookup(),
        known_identities=known_identities,
    )

    scan_start = started_at or datetime.now(timezone.utc)
    scan_end = scan_start + timedelta(seconds=6)

    devices: list[DeviceRecord] = []
    alerts = []
    for spec in _DEMO_FLEET:
        if spec.wave > wave:
            continue
        record = _build_device_record(spec, guard.network)
        # Defense in depth: verify every synthetic IP passes SubnetGuard too.
        guard.assert_ip_allowed(record.ip)
        alerts.extend(scanner.enrich_device(record))
        devices.append(record)

    devices.sort(key=lambda d: ipaddress.IPv4Address(d.ip))

    scan_id = (
        deterministic_scan_id
        if deterministic_scan_id
        else str(uuid5(NAMESPACE_DNS, f"iot-sentinel-demo-wave-{wave}-{scan_start.isoformat()}"))
    )

    return ScanReport(
        scan_id=scan_id,
        agent_id=f"{config.agent_id}-demo",
        allowed_subnet=str(guard.network),
        demo_mode=True,
        started_at=scan_start,
        finished_at=scan_end,
        warnings=[],
        alerts=alerts,
        devices=devices,
    )
