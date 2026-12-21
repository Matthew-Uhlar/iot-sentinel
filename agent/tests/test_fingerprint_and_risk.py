"""Unit tests for Phase 2 fingerprinting and deterministic risk scoring using saved sample data."""

import json
from pathlib import Path

import pytest

from iot_sentinel_agent import cli
from iot_sentinel_agent.config import AgentConfig
from iot_sentinel_agent.discovery.arp import ArpHost
from iot_sentinel_agent.models import DeviceRecord
from iot_sentinel_agent.oui import OuiLookup
from iot_sentinel_agent.scanner import NetworkScanner, load_baseline_identities

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "sample_devices.json"


def _load_fixture_cases() -> tuple[set[str], list[dict]]:
    data = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    return set(data["baseline_known_macs"]), data["cases"]


_BASELINE_MACS, _CASES = _load_fixture_cases()


@pytest.mark.parametrize("case", _CASES, ids=[c["name"] for c in _CASES])
def test_saved_sample_device_fingerprinting_and_risk_rules(case: dict) -> None:
    config = AgentConfig(allowed_subnet="192.168.1.0/24")
    scanner = NetworkScanner(
        config,
        oui_lookup=OuiLookup(),
        known_identities=_BASELINE_MACS,
    )

    record = DeviceRecord.model_validate(case["device"])
    alerts = scanner.enrich_device(record)

    assert record.device_type == case["expected_type"]
    assert record.type_confidence >= case["min_confidence"]
    assert record.risk_level == case["expected_risk_level"]

    triggered_rules = {f.rule_id for f in record.findings}
    assert triggered_rules == set(case["expected_rules"])

    expected_new = case.get("expected_new_device", False)
    assert record.is_new_device is expected_new
    if expected_new:
        assert any(a.kind == "new_device" for a in alerts)
    if record.risk_level in ("high", "critical"):
        assert any(a.kind == "high_risk" for a in alerts)


def test_phone_with_randomized_mac_still_classified_from_hostname() -> None:
    config = AgentConfig(allowed_subnet="192.168.1.0/24")
    scanner = NetworkScanner(config)
    record = DeviceRecord.model_validate(
        {
            "ip": "192.168.1.77",
            "mac": "02:DE:AD:BE:EF:01",
            "hostnames": [
                {"value": "Guest-iPhone.local", "source": "mdns", "untrusted": True}
            ],
        }
    )

    scanner.enrich_device(record)
    assert record.mac_randomized is True
    assert record.vendor is None
    assert record.device_type == "phone"
    assert record.type_confidence >= 0.5
    assert record.risk_score == 0
    assert record.risk_level == "low"


def test_load_baseline_and_cli_flags_new_device(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    baseline_file = tmp_path / "previous_scan.json"
    baseline_file.write_text(
        json.dumps(
            {
                "devices": [
                    {"ip": "192.168.1.10", "mac": "B8:27:EB:00:00:01"},
                ]
            }
        ),
        encoding="utf-8",
    )

    identities = load_baseline_identities(baseline_file)
    assert identities == {"B8:27:EB:00:00:01"}

    monkeypatch.setattr(
        "iot_sentinel_agent.scanner._default_arp",
        lambda _g, _t: (
            [
                ArpHost(ip="192.168.1.10", mac="B8:27:EB:00:00:01", source="arp"),
                ArpHost(ip="192.168.1.99", mac="C6:99:88:77:66:55", source="arp"),
            ],
            [],
        ),
    )
    monkeypatch.setattr("iot_sentinel_agent.scanner._default_mdns", lambda _g, _t: ([], []))
    monkeypatch.setattr("iot_sentinel_agent.scanner._default_ssdp", lambda _g, _t: ([], []))
    monkeypatch.setattr("iot_sentinel_agent.scanner._default_reverse_dns", lambda _ip: None)

    exit_code = cli.main(
        [
            "--subnet",
            "192.168.1.0/24",
            "--skip-ports",
            "--baseline",
            str(baseline_file),
        ]
    )
    captured = capsys.readouterr()
    assert exit_code == 0

    report = json.loads(captured.out)
    assert report["device_count"] == 2
    by_ip = {d["ip"]: d for d in report["devices"]}

    assert by_ip["192.168.1.10"]["is_new_device"] is False
    assert "Raspberry Pi" in (by_ip["192.168.1.10"]["vendor"] or "")

    assert by_ip["192.168.1.99"]["is_new_device"] is True
    assert by_ip["192.168.1.99"]["mac_randomized"] is True
    assert by_ip["192.168.1.99"]["device_type"] == "unknown"
    assert any(a["kind"] == "new_device" for a in report["alerts"])
