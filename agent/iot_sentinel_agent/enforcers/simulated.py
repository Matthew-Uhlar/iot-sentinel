"""Simulated device enforcer for Demo Mode and safe local testing."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from iot_sentinel_agent.enforcers.base import (
    DeviceEnforcer,
    EnforcementCommand,
    EnforcementResult,
)
from iot_sentinel_agent.subnet_guard import SubnetGuard


class SimulatedEnforcer(DeviceEnforcer):
    """Records simulated isolation state locally without touching real LAN hardware."""

    name = "simulated"

    def __init__(self, subnet_guard: SubnetGuard, state_file: Path | None = None) -> None:
        super().__init__(subnet_guard)
        self.state_file = state_file
        self._isolated: dict[str, dict[str, str]] = self._load_state()

    def _load_state(self) -> dict[str, dict[str, str]]:
        if self.state_file is None or not self.state_file.exists():
            return {}
        try:
            raw = json.loads(self.state_file.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save_state(self) -> None:
        if self.state_file is None:
            return
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        self.state_file.write_text(json.dumps(self._isolated, indent=2), encoding="utf-8")

    def is_isolated(self, ip: str) -> bool:
        return ip in self._isolated

    def apply(self, command: EnforcementCommand) -> EnforcementResult:
        self._isolated[command.ip] = {
            "command_id": command.command_id,
            "kind": command.kind,
            "mac": command.mac,
            "approved_by": command.approved_by,
            "applied_at": datetime.now(timezone.utc).isoformat(),
        }
        self._save_state()
        return EnforcementResult(
            operation="apply",
            success=True,
            enforcer=self.name,
            summary=(
                f"Simulated {command.kind} applied for {command.hostname or command.ip} "
                f"({command.ip}). Approved by {command.approved_by}."
            ),
            reversible=True,
            details={
                "mode": "simulated",
                "ip": command.ip,
                "mac": command.mac,
                "active_isolated_count": len(self._isolated),
            },
        )

    def undo(self, command: EnforcementCommand) -> EnforcementResult:
        existed = self._isolated.pop(command.ip, None) is not None
        self._save_state()
        return EnforcementResult(
            operation="undo",
            success=True,
            enforcer=self.name,
            summary=(
                f"Simulated isolation reverted for {command.hostname or command.ip} ({command.ip})."
                if existed
                else f"Device {command.ip} was not in simulated isolation; state confirmed clear."
            ),
            reversible=True,
            details={
                "mode": "simulated",
                "ip": command.ip,
                "was_isolated": existed,
                "active_isolated_count": len(self._isolated),
            },
        )
