"""Factory for selecting the configured Phase 7 device enforcer."""

from __future__ import annotations

import os
from pathlib import Path

from iot_sentinel_agent.enforcers.alert_only import AlertOnlyEnforcer
from iot_sentinel_agent.enforcers.base import DeviceEnforcer
from iot_sentinel_agent.enforcers.pihole import PiholeEnforcer
from iot_sentinel_agent.enforcers.simulated import SimulatedEnforcer
from iot_sentinel_agent.subnet_guard import SubnetGuard


def create_enforcer(
    mode: str,
    subnet_guard: SubnetGuard,
    *,
    state_file: Path | None = None,
) -> DeviceEnforcer:
    """Instantiate an enforcer adapter by name ('simulated', 'pihole' or 'alert_only')."""
    normalized = (mode or "simulated").strip().lower()
    if normalized == "simulated":
        return SimulatedEnforcer(subnet_guard, state_file=state_file)
    if normalized == "alert_only":
        router_label = os.getenv("ROUTER_LABEL", "My Spectrum App (Spectrum WiFi 7)")
        return AlertOnlyEnforcer(subnet_guard, router_label=router_label)
    if normalized == "pihole":
        return PiholeEnforcer(
            subnet_guard,
            base_url=os.getenv("PIHOLE_BASE_URL") or os.getenv("PIHOLE_API_URL", ""),
            api_password=os.getenv("PIHOLE_API_PASSWORD") or os.getenv("PIHOLE_API_TOKEN", ""),
            block_group_id=int(os.getenv("PIHOLE_BLOCK_GROUP_ID", "1")),
            default_group_id=int(os.getenv("PIHOLE_DEFAULT_GROUP_ID", "0")),
        )
    raise ValueError(
        f"Unsupported enforcer mode '{mode}'. Choose one of: simulated, pihole, alert_only."
    )
