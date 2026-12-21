"""Gentle, rate-limited TCP port checking and read-only banner capture.

Safety rules enforced here:
- Every target IP is verified by SubnetGuard before opening any socket.
- Every probe goes through RateLimiter so low-power IoT devices are not flooded.
- Only read-only TCP connects, passive greeting reads and minimal HTTP GET /
  requests are performed. No exploits, fuzzing or authentication attempts.
- Every captured banner or page title is wrapped in UntrustedText.
"""

from __future__ import annotations

import re
import socket
import ssl
from collections.abc import Sequence

from iot_sentinel_agent.models import PortObservation, UntrustedText
from iot_sentinel_agent.rate_limiter import RateLimiter
from iot_sentinel_agent.subnet_guard import SubnetGuard

PORT_SERVICE_NAMES: dict[int, str] = {
    22: "ssh",
    23: "telnet",
    80: "http",
    443: "https",
    554: "rtsp",
    1883: "mqtt",
    8080: "http-alt",
    8443: "https-alt",
}

PLAIN_HTTP_PORTS = frozenset({80, 8080})
TLS_HTTP_PORTS = frozenset({443, 8443})
PASSIVE_BANNER_PORTS = frozenset({22, 23, 554})

_TITLE_PATTERN = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_MAX_HTTP_READ_BYTES = 8192
_MAX_BANNER_READ_BYTES = 512


def guess_service_name(port: int) -> str:
    """Return a friendly protocol label for common IoT ports."""
    return PORT_SERVICE_NAMES.get(port, f"tcp-{port}")


def parse_http_response(raw: bytes) -> tuple[str | None, str | None]:
    """Extract Server header and HTML <title> from a raw HTTP response."""
    text = raw.decode("utf-8", errors="replace")
    header_block, _, body = text.partition("\r\n\r\n")
    if not body and "\n\n" in text:
        header_block, _, body = text.partition("\n\n")

    server_header: str | None = None
    for line in header_block.splitlines()[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        if name.strip().lower() == "server":
            candidate = value.strip()
            if candidate:
                server_header = candidate
            break

    title: str | None = None
    match = _TITLE_PATTERN.search(body)
    if match:
        candidate_title = " ".join(match.group(1).split())
        if candidate_title:
            title = candidate_title

    return server_header, title


def _read_http_metadata(
    sock: socket.socket,
    ip: str,
    *,
    use_tls: bool,
    timeout: float,
) -> tuple[UntrustedText | None, UntrustedText | None]:
    """Send one minimal read-only HTTP GET / and parse Server header and title."""
    conn: socket.socket = sock
    try:
        if use_tls:
            # Read-only metadata probe against local IoT devices that often use
            # self-signed certificates; never sends credentials or sensitive data.
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            conn = context.wrap_socket(sock, server_hostname=ip)
            conn.settimeout(timeout)

        request = (
            f"GET / HTTP/1.0\r\n"
            f"Host: {ip}\r\n"
            f"User-Agent: IoT-Sentinel-ReadOnly/0.1\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        conn.sendall(request)

        chunks: list[bytes] = []
        total = 0
        while total < _MAX_HTTP_READ_BYTES:
            try:
                chunk = conn.recv(min(2048, _MAX_HTTP_READ_BYTES - total))
            except TimeoutError:
                break
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)

        if not chunks:
            return None, None

        server_str, title_str = parse_http_response(b"".join(chunks))
        banner = (
            UntrustedText(value=server_str, source="http_server_header")
            if server_str
            else None
        )
        http_title = (
            UntrustedText(value=title_str, source="http_title") if title_str else None
        )
        return banner, http_title
    except (OSError, ssl.SSLError, ValueError):
        return None, None
    finally:
        if conn is not sock:
            try:
                conn.close()
            except OSError:
                pass


def _read_passive_banner(sock: socket.socket, timeout: float) -> UntrustedText | None:
    """Passively read a short greeting banner without sending commands."""
    try:
        sock.settimeout(min(timeout, 0.5))
        data = sock.recv(_MAX_BANNER_READ_BYTES)
    except (OSError, TimeoutError):
        return None

    if not data:
        return None

    decoded = data.decode("utf-8", errors="replace").strip()
    if not decoded:
        return None
    try:
        return UntrustedText(value=decoded, source="tcp_banner")
    except ValueError:
        return None


def probe_tcp_port(
    ip: str,
    port: int,
    *,
    subnet_guard: SubnetGuard,
    rate_limiter: RateLimiter,
    timeout: float = 0.75,
) -> PortObservation | None:
    """Check one TCP port on an allowed host and gather safe metadata if open."""
    subnet_guard.assert_ip_allowed(ip)
    rate_limiter.acquire()

    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except (OSError, TimeoutError):
        return None

    banner: UntrustedText | None = None
    http_title: UntrustedText | None = None
    try:
        sock.settimeout(timeout)
        if port in PLAIN_HTTP_PORTS:
            banner, http_title = _read_http_metadata(
                sock, ip, use_tls=False, timeout=timeout
            )
        elif port in TLS_HTTP_PORTS:
            banner, http_title = _read_http_metadata(
                sock, ip, use_tls=True, timeout=timeout
            )
        elif port in PASSIVE_BANNER_PORTS:
            banner = _read_passive_banner(sock, timeout=timeout)
    finally:
        try:
            sock.close()
        except OSError:
            pass

    return PortObservation(
        port=port,
        service_guess=guess_service_name(port),
        banner=banner,
        http_title=http_title,
    )


def scan_device_ports(
    ip: str,
    ports: Sequence[int],
    *,
    subnet_guard: SubnetGuard,
    rate_limiter: RateLimiter,
    timeout: float = 0.75,
) -> list[PortObservation]:
    """Scan a short allow-listed set of TCP ports on one allowed LAN host."""
    subnet_guard.assert_ip_allowed(ip)
    open_ports: list[PortObservation] = []
    for port in ports:
        observation = probe_tcp_port(
            ip,
            port,
            subnet_guard=subnet_guard,
            rate_limiter=rate_limiter,
            timeout=timeout,
        )
        if observation is not None:
            open_ports.append(observation)
    return open_ports
