"""Offline unit tests for the Phase 3 platform HTTP scan uploader."""

from unittest.mock import MagicMock

import pytest

from iot_sentinel_agent.models import ScanReport
from iot_sentinel_agent.uploader import UploadError, upload_scan_report


def test_upload_scan_report_posts_json_with_agent_token() -> None:
    report = ScanReport(agent_id="home-pc", allowed_subnet="192.168.1.0/24")

    mock_response = MagicMock()
    mock_response.status_code = 201
    mock_response.json.return_value = {
        "scanDbId": 7,
        "externalScanId": report.scan_id,
        "duplicate": False,
        "devicesProcessed": 0,
        "alertsCreated": 0,
    }
    mock_session = MagicMock()
    mock_session.post.return_value = mock_response

    result = upload_scan_report(
        report,
        api_url="http://localhost:8080/",
        agent_token="secret-dev-token",
        session=mock_session,
    )

    assert result.status_code == 201
    assert result.scan_db_id == 7
    assert result.duplicate is False

    called_url = mock_session.post.call_args.args[0]
    called_headers = mock_session.post.call_args.kwargs["headers"]
    assert called_url == "http://localhost:8080/api/scans"
    assert called_headers["X-Agent-Token"] == "secret-dev-token"
    assert called_headers["Content-Type"] == "application/json"


def test_upload_scan_report_rejects_bad_url_or_http_error() -> None:
    report = ScanReport(agent_id="home-pc", allowed_subnet="192.168.1.0/24")

    with pytest.raises(UploadError, match="http://"):
        upload_scan_report(report, api_url="ftp://example.com", agent_token="tok")

    with pytest.raises(UploadError, match="AGENT_API_TOKEN"):
        upload_scan_report(report, api_url="http://localhost:8080", agent_token="   ")

    mock_response = MagicMock()
    mock_response.status_code = 401
    mock_response.text = "Unauthorized"
    mock_session = MagicMock()
    mock_session.post.return_value = mock_response

    with pytest.raises(UploadError, match="HTTP 401"):
        upload_scan_report(
            report,
            api_url="http://localhost:8080",
            agent_token="wrong",
            session=mock_session,
        )
