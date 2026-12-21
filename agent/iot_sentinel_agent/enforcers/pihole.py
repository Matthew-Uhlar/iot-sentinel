"""Pi-hole v6 DNS-blocking enforcer for Phase 7 approval-gated isolation.

Assigns an approved device IP/MAC to a dedicated Pi-hole block group
(default: 'iot-sentinel-isolated') and restores the default group on undo.
"""

from __future__ import annotations

import requests

from iot_sentinel_agent.enforcers.base import (
    DeviceEnforcer,
    EnforcementCommand,
    EnforcementResult,
)
from iot_sentinel_agent.subnet_guard import SubnetGuard


class PiholeEnforcer(DeviceEnforcer):
    """Enforces DNS-level isolation through the Pi-hole v6 REST API."""

    name = "pihole"

    def __init__(
        self,
        subnet_guard: SubnetGuard,
        *,
        base_url: str,
        api_password: str,
        block_group_id: int = 1,
        default_group_id: int = 0,
        timeout_seconds: float = 10.0,
        session: requests.Session | None = None,
    ) -> None:
        super().__init__(subnet_guard)
        if not base_url or not base_url.strip():
            raise ValueError("PIHOLE_BASE_URL is required for PiholeEnforcer.")
        if not api_password or not api_password.strip():
            raise ValueError("PIHOLE_API_PASSWORD is required for PiholeEnforcer.")
        self.base_url = base_url.rstrip("/")
        self.api_password = api_password
        self.block_group_id = block_group_id
        self.default_group_id = default_group_id
        self.timeout_seconds = timeout_seconds
        self.session = session or requests.Session()

    def _authenticate(self) -> str:
        resp = self.session.post(
            f"{self.base_url}/api/auth",
            json={"password": self.api_password},
            timeout=self.timeout_seconds,
        )
        resp.raise_for_status()
        data = resp.json()
        sid = data.get("session", {}).get("sid")
        if not sid:
            raise RuntimeError("Pi-hole authentication succeeded without a session SID.")
        return str(sid)

    def _upsert_client_groups(self, sid: str, client_id: str, groups: list[int], comment: str) -> None:
        headers = {"X-FTL-SID": sid}
        update_resp = self.session.put(
            f"{self.base_url}/api/clients/{client_id}",
            headers=headers,
            json={"groups": groups, "comment": comment},
            timeout=self.timeout_seconds,
        )
        if update_resp.status_code == 404:
            create_resp = self.session.post(
                f"{self.base_url}/api/clients",
                headers=headers,
                json={"client": client_id, "groups": groups, "comment": comment},
                timeout=self.timeout_seconds,
            )
            create_resp.raise_for_status()
            return
        update_resp.raise_for_status()

    def apply(self, command: EnforcementCommand) -> EnforcementResult:
        client_id = command.mac.upper() if command.mac else command.ip
        try:
            sid = self._authenticate()
            self._upsert_client_groups(
                sid,
                client_id,
                [self.block_group_id],
                f"IoT Sentinel isolated (action #{command.action_id}, approved by {command.approved_by})",
            )
            return EnforcementResult(
                operation="apply",
                success=True,
                enforcer=self.name,
                summary=(
                    f"Assigned {client_id} ({command.ip}) to Pi-hole block group "
                    f"{self.block_group_id}. Approved by {command.approved_by}."
                ),
                reversible=True,
                details={
                    "client_id": client_id,
                    "ip": command.ip,
                    "group_id": self.block_group_id,
                    "pihole_url": self.base_url,
                },
            )
        except Exception as exc:
            return EnforcementResult(
                operation="apply",
                success=False,
                enforcer=self.name,
                summary=f"Pi-hole DNS isolation failed for {client_id}: {exc}",
                reversible=True,
                details={"client_id": client_id, "error": str(exc)},
            )

    def undo(self, command: EnforcementCommand) -> EnforcementResult:
        client_id = command.mac.upper() if command.mac else command.ip
        try:
            sid = self._authenticate()
            self._upsert_client_groups(
                sid,
                client_id,
                [self.default_group_id],
                f"IoT Sentinel restored (action #{command.action_id}, reverted by {command.approved_by})",
            )
            return EnforcementResult(
                operation="undo",
                success=True,
                enforcer=self.name,
                summary=(
                    f"Restored {client_id} ({command.ip}) to Pi-hole default group "
                    f"{self.default_group_id}."
                ),
                reversible=True,
                details={
                    "client_id": client_id,
                    "ip": command.ip,
                    "group_id": self.default_group_id,
                    "pihole_url": self.base_url,
                },
            )
        except Exception as exc:
            return EnforcementResult(
                operation="undo",
                success=False,
                enforcer=self.name,
                summary=f"Pi-hole undo failed for {client_id}: {exc}",
                reversible=True,
                details={"client_id": client_id, "error": str(exc)},
            )
