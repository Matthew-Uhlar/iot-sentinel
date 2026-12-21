"""Offline unit tests for gentle TCP port scanning and HTTP/banner parsing."""

from unittest.mock import MagicMock

import pytest

from iot_sentinel_agent import port_scanner
from iot_sentinel_agent.rate_limiter import RateLimiter
from iot_sentinel_agent.subnet_guard import SubnetGuard, SubnetViolationError


def test_parse_http_response_extracts_server_and_title() -> None:
    raw = (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: Boa/0.94.14rc21\r\n"
        b"Content-Type: text/html\r\n\r\n"
        b"<html><head><title>\n  IP Camera   Admin \n</title></head></html>"
    )
    server, title = port_scanner.parse_http_response(raw)
    assert server == "Boa/0.94.14rc21"
    assert title == "IP Camera Admin"


def test_port_scanner_blocks_out_of_subnet_before_opening_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    connect_mock = MagicMock()
    monkeypatch.setattr(port_scanner.socket, "create_connection", connect_mock)

    guard = SubnetGuard("192.168.1.0/24")
    limiter = RateLimiter(100.0, clock=lambda: 0.0, sleeper=lambda _: None)

    with pytest.raises(SubnetViolationError):
        port_scanner.scan_device_ports(
            "8.8.8.8",
            [80, 443],
            subnet_guard=guard,
            rate_limiter=limiter,
        )

    connect_mock.assert_not_called()


def test_probe_tcp_port_captures_http_metadata_and_ssh_banner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard = SubnetGuard("192.168.1.0/24")
    limiter = RateLimiter(100.0, clock=lambda: 0.0, sleeper=lambda _: None)

    def fake_create_connection(address: tuple[str, int], timeout: float) -> MagicMock:
        _, port = address
        sock = MagicMock()
        if port == 80:
            sock.recv.side_effect = [
                b"HTTP/1.0 200 OK\r\nServer: lighttpd/1.4.55\r\n\r\n<title>Router Admin</title>",
                b"",
            ]
            return sock
        if port == 22:
            sock.recv.return_value = b"SSH-2.0-OpenSSH_8.9p1\r\n"
            return sock
        raise OSError("Connection refused")

    monkeypatch.setattr(port_scanner.socket, "create_connection", fake_create_connection)

    results = port_scanner.scan_device_ports(
        "192.168.1.40",
        [22, 23, 80],
        subnet_guard=guard,
        rate_limiter=limiter,
    )

    assert [obs.port for obs in results] == [22, 80]

    ssh_obs = results[0]
    assert ssh_obs.service_guess == "ssh"
    assert ssh_obs.banner is not None
    assert ssh_obs.banner.value == "SSH-2.0-OpenSSH_8.9p1"
    assert ssh_obs.banner.untrusted is True

    http_obs = results[1]
    assert http_obs.service_guess == "http"
    assert http_obs.banner is not None
    assert http_obs.banner.value == "lighttpd/1.4.55"
    assert http_obs.http_title is not None
    assert http_obs.http_title.value == "Router Admin"
    assert http_obs.http_title.untrusted is True
