"""Offline unit tests for Phase 4 Demo Mode and the simulated 25-device network."""

import json
from unittest.mock import MagicMock

import pytest

from iot_sentinel_agent import cli
from iot_sentinel_agent.config import AgentConfig
from iot_sentinel_agent.demo import generate_demo_scan
from iot_sentinel_agent.uploader import UploadResult


def test_demo_generator_produces_realistic_25_device_fleet_and_planted_issues() -> None:
    config = AgentConfig(allowed_subnet="192.168.1.0/24", demo_mode=True)
    wave1 = generate_demo_scan(config, wave=1)
    assert wave1.demo_mode is True
    assert wave1.device_count == 23

    wave1_macs = {d.mac for d in wave1.devices if d.mac}
    wave2 = generate_demo_scan(config, wave=2, known_identities=wave1_macs)
    assert wave2.demo_mode is True
    assert wave2.device_count == 25

    # Verify diverse device categories
    categories = {d.device_type for d in wave2.devices}
    assert {"camera", "tv", "printer", "phone", "laptop", "desktop", "smart_plug", "router", "unknown"}.issubset(
        categories
    )

    by_hostname = {
        d.hostnames[0].value: d for d in wave2.devices if d.hostnames
    }

    # Planted problem 1: Front Door Camera with Telnet + Boa + RTSP
    cam = by_hostname["Front-Door-Camera.local"]
    assert cam.device_type == "camera"
    assert cam.risk_level == "critical"
    cam_rules = {f.rule_id for f in cam.findings}
    assert {"telnet_open", "unencrypted_admin_page", "legacy_firmware_banner", "plaintext_iot_protocol"}.issubset(
        cam_rules
    )

    # Planted problem 2: Outdated router firmware + UPnP exposed
    router = by_hostname["Home-Router.lan"]
    assert router.device_type == "router"
    router_rules = {f.rule_id for f in router.findings}
    assert {"upnp_exposed", "legacy_firmware_banner"}.issubset(router_rules)

    # Planted problem 3: Clean low-risk device has zero findings
    desktop = by_hostname["Study-Desktop-PC.lan"]
    assert desktop.device_type == "desktop"
    assert desktop.risk_score == 0
    assert desktop.findings == []

    # Planted problem 4: Two overnight arrivals trigger new_device alerts in wave 2
    new_devices = [d for d in wave2.devices if d.is_new_device]
    assert len(new_devices) == 2
    assert any(a.kind == "new_device" for a in wave2.alerts)


def test_demo_mode_env_var_never_calls_real_network_discovery(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    arp_spy = MagicMock(side_effect=AssertionError("Real ARP sweep must not run in DEMO_MODE"))
    monkeypatch.setattr("iot_sentinel_agent.scanner._default_arp", arp_spy)
    monkeypatch.setenv("DEMO_MODE", "true")
    monkeypatch.setenv("ALLOWED_SUBNET", "10.0.50.0/24")

    exit_code = cli.main(["--compact"])
    captured = capsys.readouterr()

    assert exit_code == 0
    arp_spy.assert_not_called()
    report = json.loads(captured.out)
    assert report["demo_mode"] is True
    assert report["allowed_subnet"] == "10.0.50.0/24"
    assert report["device_count"] == 25
    assert all(d["ip"].startswith("10.0.50.") for d in report["devices"])


def test_demo_two_step_uploads_wave1_and_wave2(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    uploaded_ids: list[str] = []

    def fake_upload(report, *, api_url, agent_token, timeout_seconds=15.0, session=None):
        uploaded_ids.append(report.scan_id)
        return UploadResult(
            status_code=201,
            scan_db_id=len(uploaded_ids),
            external_scan_id=report.scan_id,
            duplicate=False,
            devices_processed=report.device_count,
            alerts_created=len(report.alerts),
        )

    monkeypatch.setattr("iot_sentinel_agent.cli.upload_scan_report", fake_upload)

    exit_code = cli.main(
        [
            "--demo",
            "--demo-two-step",
            "--subnet",
            "192.168.1.0/24",
            "--upload",
            "--api-url",
            "http://localhost:8080",
            "--api-token",
            "demo-token",
            "--compact",
        ]
    )
    capsys.readouterr()

    assert exit_code == 0
    assert uploaded_ids == ["demo-seed-wave-1", "demo-seed-wave-2"]
