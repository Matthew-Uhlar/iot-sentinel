"""Offline unit tests for the Phase 5 Azure Service Bus publisher."""

from unittest.mock import MagicMock

import pytest

from iot_sentinel_agent.models import ScanReport
from iot_sentinel_agent.servicebus_publisher import (
    ServiceBusPublishError,
    publish_scan_to_servicebus,
)


def test_publish_scan_to_servicebus_sets_message_id_and_uses_websockets() -> None:
    report = ScanReport(agent_id="home-pc", allowed_subnet="192.168.1.0/24", demo_mode=True)

    mock_sender = MagicMock()
    mock_sender.__enter__.return_value = mock_sender
    mock_client = MagicMock()
    mock_client.__enter__.return_value = mock_client
    mock_client.get_queue_sender.return_value = mock_sender

    captured_factory_kwargs: dict = {}

    def fake_factory(conn_str: str, **kwargs):
        captured_factory_kwargs["conn_str"] = conn_str
        captured_factory_kwargs.update(kwargs)
        return mock_client

    result = publish_scan_to_servicebus(
        report,
        connection_string="Endpoint=sb://demo.servicebus.windows.net/;SharedAccessKeyName=AgentSend;SharedAccessKey=test",
        queue_name="scan-reports",
        client_factory=fake_factory,
    )

    assert result.queue_name == "scan-reports"
    assert result.message_id == report.scan_id
    assert str(captured_factory_kwargs["transport_type"]).endswith("AmqpOverWebsocket")

    mock_client.get_queue_sender.assert_called_once_with(queue_name="scan-reports")
    sent_message = mock_sender.send_messages.call_args.args[0]
    assert sent_message.message_id == report.scan_id
    assert sent_message.content_type == "application/json"


def test_publish_scan_to_servicebus_rejects_blank_connection_string() -> None:
    report = ScanReport(agent_id="home-pc", allowed_subnet="192.168.1.0/24")
    with pytest.raises(ServiceBusPublishError, match="AZURE_SERVICEBUS_CONNECTION_STRING"):
        publish_scan_to_servicebus(report, connection_string="   ")
