"""Hard-coded subnet scope enforcement for IoT Sentinel.

Safety rule: the home agent must never scan any IP address outside the owner's
configured private home subnet. Every discovery and port-check module calls
SubnetGuard before opening a socket or sending a packet.
"""

from __future__ import annotations

import ipaddress

# Only standard RFC 1918 private home/LAN ranges are permitted.
PRIVATE_RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

# Cap subnet size to /22 (1,022 usable hosts) to prevent accidental huge scans.
MIN_PREFIX_LENGTH = 22
MAX_PREFIX_LENGTH = 30


class SubnetViolationError(ValueError):
    """Raised when a configured subnet or target IP violates safety boundaries."""


class SubnetGuard:
    """Enforces that every scan target stays strictly inside the allowed home subnet."""

    def __init__(self, allowed_subnet: str) -> None:
        self.network = self._validate_allowed_subnet(allowed_subnet)

    @staticmethod
    def _validate_allowed_subnet(cidr: str) -> ipaddress.IPv4Network:
        raw = cidr.strip()
        if not raw:
            raise SubnetViolationError(
                "ALLOWED_SUBNET is required and cannot be empty."
            )

        try:
            network = ipaddress.IPv4Network(raw, strict=True)
        except ValueError as exc:
            raise SubnetViolationError(
                f"Invalid IPv4 CIDR for ALLOWED_SUBNET '{raw}'. "
                "Use strict network notation such as '192.168.1.0/24'."
            ) from exc

        if not any(network.subnet_of(private) for private in PRIVATE_RFC1918_NETWORKS):
            raise SubnetViolationError(
                f"Refusing ALLOWED_SUBNET '{network}': only RFC 1918 private "
                "LAN ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) are permitted."
            )

        if network.prefixlen < MIN_PREFIX_LENGTH:
            raise SubnetViolationError(
                f"Refusing ALLOWED_SUBNET '{network}': prefix /{network.prefixlen} "
                f"is broader than the safety cap /{MIN_PREFIX_LENGTH}."
            )

        if network.prefixlen > MAX_PREFIX_LENGTH:
            raise SubnetViolationError(
                f"Refusing ALLOWED_SUBNET '{network}': prefix /{network.prefixlen} "
                f"is too small (maximum prefix length is /{MAX_PREFIX_LENGTH})."
            )

        return network

    def assert_ip_allowed(self, ip: str) -> ipaddress.IPv4Address:
        """Validate that an IP is a usable host inside the configured subnet."""
        raw = ip.strip()
        try:
            address = ipaddress.IPv4Address(raw)
        except ValueError as exc:
            raise SubnetViolationError(
                f"Refusing target '{raw}': not a valid IPv4 address."
            ) from exc

        if address not in self.network:
            raise SubnetViolationError(
                f"Refusing target '{address}': outside allowed subnet '{self.network}'."
            )

        if address == self.network.network_address:
            raise SubnetViolationError(
                f"Refusing target '{address}': network address is not a host target."
            )

        if address == self.network.broadcast_address:
            raise SubnetViolationError(
                f"Refusing target '{address}': broadcast address is not a host target."
            )

        if address.is_multicast or address.is_loopback or address.is_unspecified:
            raise SubnetViolationError(
                f"Refusing target '{address}': special-purpose address is not permitted."
            )

        return address

    def is_ip_allowed(self, ip: str) -> bool:
        """Return True if the IP is a valid host inside the allowed subnet."""
        try:
            self.assert_ip_allowed(ip)
        except SubnetViolationError:
            return False
        return True

    def assert_network_allowed(self, cidr: str) -> ipaddress.IPv4Network:
        """Validate that a target CIDR is equal to or inside the allowed subnet."""
        try:
            candidate = ipaddress.IPv4Network(cidr.strip(), strict=True)
        except ValueError as exc:
            raise SubnetViolationError(
                f"Refusing network '{cidr}': not a valid strict IPv4 CIDR."
            ) from exc

        if not candidate.subnet_of(self.network):
            raise SubnetViolationError(
                f"Refusing network '{candidate}': outside allowed subnet '{self.network}'."
            )
        return candidate
