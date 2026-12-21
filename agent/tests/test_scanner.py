"""End-to-end offline tests for NetworkScanner orchestration and CLI."""

import json
from pathlib import Path

import pytest

from iot_sentinel_agent import cli
from iot_sentinel_agent.config import AgentConfig
from iot_sentinel_agent.discovery.arp import ArpHost
from iot_sentinel_agent.discovery.mdns import MdnsObservation
from iot_sentinel_agent.discovery.ssdp import SsdpObservation
from iot_sentinel_agent.models import PortObservation, UntrustedText
from iot_sentinel_agent.rate_limiter import RateLimiter
from iot_sentinel_agent.scanner import NetworkScanner


def test_network_scanner_merges_sources_sorts_ips_and_drops_out_of_subnet() -> None:
    config = AgentConfig(
        allowed_subnet="192.168.1.0/24",
        agent_id="windows-home-pc",
        scan_ports=(23, 80),
    )

    def fake_arp(_guard, _timeout):
        return (
            [
                ArpHost(ip="192.168.1.25", mac="AA:BB:CC:DD:EE:02", source="arp"),
                ArpHost(ip="192.168.1.5", mac="AA:BB:CC:DD:EE:01", source="arp"),
                # Defense-in-depth check: even a buggy provider cannot leak outside IPs.
                ArpHost(ip="8.8.8.8", mac="FF:EE:DD:CC:BB:AA", source="arp"),
            ],
            [],
        )

    def fake_mdns(_guard, _listen):
        return (
            [
                MdnsObservation(
                    ip="192.168.1.25",
                    hostnames=["Front-Door-Cam.local"],
                    services=["Front Door Cam (_rtsp._tcp.local)"],
                )
            ],
            [],
        )

    def fake_ssdp(_guard, _listen):
        return (
            [
                SsdpObservation(
                    ip="192.168.1.5",
                    server="Linux UPnP/1.0 SmartTV/1.0",
                    st="upnp:rootdevice",
                )
            ],
            [],
        )

    def fake_ports(ip, _ports, _guard, _limiter, _timeout):
        if ip == "192.168.1.25":
            return [
                PortObservation(
                    port=23,
                    service_guess="telnet",
                    banner=UntrustedText(value="Cam login:", source="tcp_banner"),
                )
            ]
        return []

    scanner = NetworkScanner(
        config,
        arp_fn=fake_arp,
        mdns_fn=fake_mdns,
        ssdp_fn=fake_ssdp,
        port_scan_fn=fake_ports,
        reverse_dns_fn=lambda ip: "livingroom-tv.lan" if ip == "192.168.1.5" else None,
        rate_limiter=RateLimiter(100.0, clock=lambda: 0.0, sleeper=lambda _: None),
    )

    report = scanner.run_scan()

    assert report.agent_id == "windows-home-pc"
    assert report.allowed_subnet == "192.168.1.0/24"
    assert report.device_count == 2
    assert [d.ip for d in report.devices] == ["192.168.1.5", "192.168.1.25"]

    tv = report.devices[0]
    assert tv.mac == "AA:BB:CC:DD:EE:01"
    assert tv.discovery_sources == ["arp", "ssdp"]
    assert tv.hostnames[0].value == "livingroom-tv.lan"
    assert len(tv.ssdp_info) == 1

    cam = report.devices[1]
    assert cam.mac == "AA:BB:CC:DD:EE:02"
    assert cam.discovery_sources == ["arp", "mdns"]
    assert cam.hostnames[0].value == "Front-Door-Cam.local"
    assert [p.port for p in cam.open_ports] == [23]


def test_cli_rejects_public_subnet_with_exit_code_2(
    capsys: pytest.CaptureFixture[str],
) -> None:
    exit_code = cli.main(["--subnet", "8.8.8.0/24", "--skip-ports"])
    captured = capsys.readouterr()

    assert exit_code == 2
    assert "RFC 1918" in captured.err


def test_cli_writes_json_output_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(
        "iot_sentinel_agent.scanner._default_arp",
        lambda _g, _t: ([ArpHost(ip="192.168.1.10", mac="00:11:22:33:44:55", source="arp")], []),
    )
    monkeypatch.setattr("iot_sentinel_agent.scanner._default_mdns", lambda _g, _t: ([], []))
    monkeypatch.setattr("iot_sentinel_agent.scanner._default_ssdp", lambda _g, _t: ([], []))
    monkeypatch.setattr("iot_sentinel_agent.scanner._default_reverse_dns", lambda _ip: None)

    out_file = tmp_path / "scan.json"
    exit_code = cli.main(
        [
            "--subnet",
            "192.168.1.0/24",
            "--skip-ports",
            "--output",
            str(out_file),
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    printed = json.loads(captured.out)
    written = json.loads(out_file.read_text(encoding="utf-8"))
    assert printed == written
    assert written["device_count"] == 1
    assert written["devices"][0]["ip"] == "192.168.1.10"
