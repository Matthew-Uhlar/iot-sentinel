"""Offline IEEE OUI MAC vendor lookup with randomized MAC detection.

The first 3 bytes (OUI) of a standard IEEE MAC address identify the hardware
manufacturer. However, modern phones, tablets and some router interfaces set
the IEEE 802.3 locally administered bit (bit 1 of the first octet, mask 0x02)
to randomize their MAC addresses for privacy. Detecting that bit first avoids
misleading vendor lookups and gives fingerprinting an accurate signal.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path

from netaddr import EUI, NotRegisteredError

from iot_sentinel_agent.models import normalize_mac


@dataclass(frozen=True)
class OuiResult:
    """Result of inspecting a MAC address for vendor and randomization flags."""

    vendor: str | None
    oui_prefix: str | None
    is_randomized: bool


def is_locally_administered_mac(mac: str) -> bool:
    """Return True if the IEEE locally administered bit (0x02) is set."""
    normalized = normalize_mac(mac)
    if normalized is None:
        return False
    first_octet = int(normalized.split(":")[0], 16)
    return bool(first_octet & 0x02)


def _extract_prefix(mac: str) -> str:
    return ":".join(mac.split(":")[:3])


def load_oui_csv(path: Path) -> dict[str, str]:
    """Load an official IEEE oui.csv file (Assignment, Organization Name) into a dict."""
    overrides: dict[str, str] = {}
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            raw_assignment = (row.get("Assignment") or "").strip().upper()
            org = (row.get("Organization Name") or "").strip()
            if len(raw_assignment) == 6 and org:
                prefix = f"{raw_assignment[0:2]}:{raw_assignment[2:4]}:{raw_assignment[4:6]}"
                overrides[prefix] = org
    return overrides


class OuiLookup:
    """Resolves MAC addresses to manufacturers using optional overrides plus netaddr."""

    def __init__(
        self,
        *,
        overrides: dict[str, str] | None = None,
        oui_csv_path: Path | None = None,
    ) -> None:
        self._overrides: dict[str, str] = {}
        if oui_csv_path is not None and oui_csv_path.exists():
            self._overrides.update(load_oui_csv(oui_csv_path))
        if overrides:
            for prefix, vendor in overrides.items():
                clean_prefix = prefix.strip().replace("-", ":").upper()
                self._overrides[clean_prefix] = vendor.strip()

    def lookup(self, mac: str | None) -> OuiResult:
        """Look up the manufacturer for a MAC address, flagging randomized MACs first."""
        if mac is None:
            return OuiResult(vendor=None, oui_prefix=None, is_randomized=False)

        try:
            normalized = normalize_mac(mac)
        except ValueError:
            return OuiResult(vendor=None, oui_prefix=None, is_randomized=False)

        if normalized is None:
            return OuiResult(vendor=None, oui_prefix=None, is_randomized=False)

        prefix = _extract_prefix(normalized)

        # Check explicit overrides first so custom/local entries always win.
        if prefix in self._overrides:
            return OuiResult(
                vendor=self._overrides[prefix],
                oui_prefix=prefix,
                is_randomized=is_locally_administered_mac(normalized),
            )

        if is_locally_administered_mac(normalized):
            return OuiResult(vendor=None, oui_prefix=prefix, is_randomized=True)

        try:
            registration = EUI(normalized).oui.registration()
            vendor = registration.org.strip() if registration and registration.org else None
        except (NotRegisteredError, IndexError, ValueError):
            vendor = None

        return OuiResult(vendor=vendor, oui_prefix=prefix, is_randomized=False)
