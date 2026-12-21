"""HTTP upload client sending validated ScanReport JSON to the Spring Boot platform.

Used in Phase 3 for local platform ingestion (POST /api/scans authenticated with
X-Agent-Token). Replaced by Azure Service Bus queue publishing in Phase 5 while
keeping the same ScanReport JSON schema.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import requests

from iot_sentinel_agent.models import ScanReport


class UploadError(RuntimeError):
    """Raised when uploading a scan report to the platform API fails."""


@dataclass(frozen=True)
class UploadResult:
    """Summary returned by POST /api/scans."""

    status_code: int
    scan_db_id: int | None
    external_scan_id: str
    duplicate: bool
    devices_processed: int
    alerts_created: int


def upload_scan_report(
    report: ScanReport,
    *,
    api_url: str,
    agent_token: str,
    timeout_seconds: float = 15.0,
    session: Any | None = None,
) -> UploadResult:
    """POST a ScanReport JSON payload to the platform's /api/scans endpoint."""
    base = api_url.strip().rstrip("/")
    if not base.startswith(("http://", "https://")):
        raise UploadError(f"Invalid PLATFORM_API_URL '{api_url}': must start with http:// or https://.")
    if not agent_token.strip():
        raise UploadError("AGENT_API_TOKEN is required to upload scans to the platform.")

    endpoint = f"{base}/api/scans"
    http_client = session if session is not None else requests

    try:
        response = http_client.post(
            endpoint,
            data=report.model_dump_json().encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "X-Agent-Token": agent_token.strip(),
            },
            timeout=timeout_seconds,
        )
    except requests.RequestException as exc:
        raise UploadError(f"Failed to connect to platform at {endpoint}: {exc}") from exc

    if response.status_code not in (200, 201):
        raise UploadError(
            f"Platform rejected scan upload with HTTP {response.status_code}: {response.text[:300]}"
        )

    body = response.json()
    return UploadResult(
        status_code=response.status_code,
        scan_db_id=body.get("scanDbId"),
        external_scan_id=str(body.get("externalScanId", report.scan_id)),
        duplicate=bool(body.get("duplicate", False)),
        devices_processed=int(body.get("devicesProcessed", report.device_count)),
        alerts_created=int(body.get("alertsCreated", 0)),
    )
