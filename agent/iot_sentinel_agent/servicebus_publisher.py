"""Azure Service Bus publisher for sending scan reports over outbound HTTPS (port 443).

Uses AMQP over WebSockets so the home agent works behind standard residential
routers and firewalls without opening inbound ports or relying on TCP 5671.
Each message carries message_id = report.scan_id so the cloud ingestion service
can deduplicate retries idempotently.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from iot_sentinel_agent.models import ScanReport


class ServiceBusPublishError(RuntimeError):
    """Raised when publishing a ScanReport to Azure Service Bus fails."""


@dataclass(frozen=True)
class PublishResult:
    """Confirmation returned after enqueuing a scan report on Azure Service Bus."""

    queue_name: str
    message_id: str
    device_count: int


def publish_scan_to_servicebus(
    report: ScanReport,
    *,
    connection_string: str,
    queue_name: str = "scan-reports",
    client_factory: Callable[..., Any] | None = None,
) -> PublishResult:
    """Send a validated ScanReport JSON payload to an Azure Service Bus queue."""
    conn_str = connection_string.strip()
    if not conn_str:
        raise ServiceBusPublishError(
            "AZURE_SERVICEBUS_CONNECTION_STRING is required for Service Bus publishing."
        )
    clean_queue = queue_name.strip()
    if not clean_queue:
        raise ServiceBusPublishError("Service Bus queue name cannot be blank.")

    try:
        from azure.servicebus import ServiceBusClient, ServiceBusMessage, TransportType
    except ImportError as exc:
        raise ServiceBusPublishError(
            "azure-servicebus package is not installed. Run `pip install -e .`."
        ) from exc

    message = ServiceBusMessage(
        body=report.model_dump_json(),
        message_id=report.scan_id,
        content_type="application/json",
        application_properties={
            "agent_id": report.agent_id,
            "allowed_subnet": report.allowed_subnet,
            "demo_mode": str(report.demo_mode).lower(),
            "schema_version": report.schema_version,
        },
    )

    factory = client_factory or ServiceBusClient.from_connection_string
    try:
        client = factory(conn_str, transport_type=TransportType.AmqpOverWebsocket)
        with client:
            sender = client.get_queue_sender(queue_name=clean_queue)
            with sender:
                sender.send_messages(message)
    except Exception as exc:  # noqa: BLE001
        raise ServiceBusPublishError(
            f"Failed to publish scan {report.scan_id} to queue '{clean_queue}': {exc}"
        ) from exc

    return PublishResult(
        queue_name=clean_queue,
        message_id=report.scan_id,
        device_count=report.device_count,
    )
