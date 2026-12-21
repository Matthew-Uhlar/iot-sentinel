"""Offline unit tests for IEEE OUI lookup and randomized MAC detection."""

from pathlib import Path

from iot_sentinel_agent.oui import OuiLookup, is_locally_administered_mac


def test_detects_locally_administered_randomized_macs() -> None:
    # Bit 1 (0x02) of first octet set -> randomized / locally administered
    assert is_locally_administered_mac("02:11:22:33:44:55") is True
    assert is_locally_administered_mac("C6:05:5B:00:00:01") is True
    assert is_locally_administered_mac("2E:67:BE:00:00:01") is True

    # Standard IEEE globally unique OUIs (bit 1 clear)
    assert is_locally_administered_mac("B8:27:EB:00:00:01") is False
    assert is_locally_administered_mac("24:0A:C4:00:00:01") is False


def test_oui_lookup_resolves_known_ieee_vendors_offline() -> None:
    lookup = OuiLookup()

    rpi = lookup.lookup("b8-27-eb-11-22-33")
    assert rpi.is_randomized is False
    assert rpi.oui_prefix == "B8:27:EB"
    assert rpi.vendor is not None
    assert "raspberry pi" in rpi.vendor.lower()

    esp = lookup.lookup("24:0A:C4:01:02:03")
    assert esp.is_randomized is False
    assert esp.vendor is not None
    assert "espressif" in esp.vendor.lower()


def test_oui_lookup_marks_randomized_mac_without_bogus_vendor() -> None:
    lookup = OuiLookup()
    res = lookup.lookup("C6:11:22:33:44:55")
    assert res.is_randomized is True
    assert res.vendor is None
    assert res.oui_prefix == "C6:11:22"


def test_oui_lookup_supports_ieee_csv_override_file(tmp_path: Path) -> None:
    csv_file = tmp_path / "oui.csv"
    csv_file.write_text(
        "Registry,Assignment,Organization Name,Organization Address\n"
        "MA-L,001122,Synthetic Test Corp,123 Lab Way\n",
        encoding="utf-8",
    )
    lookup = OuiLookup(oui_csv_path=csv_file)
    res = lookup.lookup("00:11:22:AA:BB:CC")
    assert res.vendor == "Synthetic Test Corp"
    assert res.is_randomized is False


def test_oui_lookup_handles_none_and_invalid_mac() -> None:
    lookup = OuiLookup()
    assert lookup.lookup(None).vendor is None
    assert lookup.lookup("invalid-mac").vendor is None
