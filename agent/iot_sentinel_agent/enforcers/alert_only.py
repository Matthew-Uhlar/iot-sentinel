"""Alert-only enforcer for ISP routers without a local LAN API (such as Spectrum WiFi 7)."""

from __future__ import annotations

from iot_sentinel_agent.enforcers.base import (
    DeviceEnforcer,
    EnforcementCommand,
    EnforcementResult,
)
from iot_sentinel_agent.subnet_guard import SubnetGuard


class AlertOnlyEnforcer(DeviceEnforcer):
    """Generates exact manual router steps when automatic router API control is unavailable."""

    name = "alert_only"

    def __init__(self, subnet_guard: SubnetGuard, router_label: str = "My Spectrum App (Spectrum WiFi 7)") -> None:
        super().__init__(subnet_guard)
        self.router_label = router_label

    def apply(self, command: EnforcementCommand) -> EnforcementResult:
        device_ref = f"{command.hostname or command.ip} (IP {command.ip}, MAC {command.mac or 'unknown'})"
        steps = [
            f"Open {self.router_label} -> Services -> Equipment -> Connected Devices.",
            f"Locate {device_ref}.",
            "Tap 'Pause Device' to immediately block internet access while keeping the incident auditable.",
            "Confirm in IoT Sentinel once the pause is active or firmware is updated.",
        ]
        return EnforcementResult(
            operation="apply",
            success=True,
            enforcer=self.name,
            summary=(
                f"Router has no local LAN API. Generated manual pause checklist for {device_ref} "
                f"in {self.router_label}."
            ),
            reversible=True,
            details={
                "router": self.router_label,
                "manual_action_required": True,
                "steps": steps,
            },
        )

    def undo(self, command: EnforcementCommand) -> EnforcementResult:
        device_ref = f"{command.hostname or command.ip} (IP {command.ip}, MAC {command.mac or 'unknown'})"
        steps = [
            f"Open {self.router_label} -> Services -> Equipment -> Paused Devices.",
            f"Select {device_ref} and tap 'Unpause Device' to restore network connectivity.",
        ]
        return EnforcementResult(
            operation="undo",
            success=True,
            enforcer=self.name,
            summary=(
                f"Generated manual unpause checklist for {device_ref} in {self.router_label}."
            ),
            reversible=True,
            details={
                "router": self.router_label,
                "manual_action_required": True,
                "steps": steps,
            },
        )
