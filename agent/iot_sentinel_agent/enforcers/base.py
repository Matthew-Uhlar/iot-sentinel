"""Base contract and safety models for pluggable Phase 7 device enforcers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

from iot_sentinel_agent.subnet_guard import SubnetGuard


class EnforcementCommand(BaseModel):
    """Human-approved command consumed from Azure Service Bus 'commands' queue."""

    command_id: str = Field(min_length=1, max_length=128)
    action_id: int = Field(ge=1)
    operation: Literal["apply", "undo"]
    kind: Literal["isolate", "block", "monitor"]
    device_id: int = Field(ge=1)
    ip: str = Field(min_length=7, max_length=45)
    mac: str = Field(default="", max_length=32)
    hostname: str = Field(default="", max_length=255)
    approved_by: str = Field(min_length=1, max_length=128)
    reason: str = Field(min_length=1, max_length=1000)


class EnforcementResult(BaseModel):
    """Structured outcome returned by an enforcer and posted back to the platform."""

    operation: Literal["apply", "undo"]
    success: bool
    enforcer: str = Field(min_length=1, max_length=64)
    summary: str = Field(min_length=1, max_length=1000)
    reversible: bool = True
    details: dict[str, Any] = Field(default_factory=dict)
    executed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class DeviceEnforcer(ABC):
    """Abstract base class for pluggable LAN enforcement backends.

    Every enforcer receives a SubnetGuard and MUST validate target IPs
    through execute() before calling adapter-specific apply/undo logic.
    """

    name: str = "base"

    def __init__(self, subnet_guard: SubnetGuard) -> None:
        self.subnet_guard = subnet_guard

    def execute(self, command: EnforcementCommand) -> EnforcementResult:
        """Validate target IP against ALLOWED_SUBNET, then dispatch apply or undo."""
        self.subnet_guard.assert_ip_allowed(command.ip)
        if command.operation == "apply":
            return self.apply(command)
        return self.undo(command)

    @abstractmethod
    def apply(self, command: EnforcementCommand) -> EnforcementResult:
        """Apply human-approved isolation or policy for the target device."""

    @abstractmethod
    def undo(self, command: EnforcementCommand) -> EnforcementResult:
        """Revert a previously applied isolation or policy."""
