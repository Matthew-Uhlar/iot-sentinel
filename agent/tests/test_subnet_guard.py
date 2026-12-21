"""Unit tests for SubnetGuard hard-coded scope enforcement."""

import pytest

from iot_sentinel_agent.subnet_guard import SubnetGuard, SubnetViolationError


@pytest.mark.parametrize(
    "cidr",
    [
        "192.168.1.0/24",
        "192.168.0.0/24",
        "10.0.10.0/24",
        "172.16.4.0/22",
        "192.168.50.0/28",
    ],
)
def test_accepts_valid_private_home_subnets(cidr: str) -> None:
    guard = SubnetGuard(cidr)
    assert str(guard.network) == cidr


@pytest.mark.parametrize(
    "bad_cidr",
    [
        "",
        "   ",
        "not-a-subnet",
        "192.168.1.55/24",  # host bits set (non-strict)
        "0.0.0.0/0",  # entire internet
        "8.8.8.0/24",  # public IPv4
        "1.1.1.0/24",  # public IPv4
        "169.254.1.0/24",  # link-local
        "127.0.0.0/24",  # loopback
        "100.64.0.0/24",  # CGNAT
        "10.0.0.0/8",  # broader than /22 safety cap
        "192.168.0.0/16",  # broader than /22 safety cap
        "192.168.1.0/31",  # narrower than /30
        "192.168.1.1/32",  # single host, not subnet
    ],
)
def test_rejects_unsafe_or_invalid_subnets(bad_cidr: str) -> None:
    with pytest.raises(SubnetViolationError):
        SubnetGuard(bad_cidr)


def test_allows_hosts_inside_subnet_and_blocks_outside_or_special_ips() -> None:
    guard = SubnetGuard("192.168.1.0/24")

    assert str(guard.assert_ip_allowed("192.168.1.1")) == "192.168.1.1"
    assert str(guard.assert_ip_allowed("192.168.1.254")) == "192.168.1.254"
    assert guard.is_ip_allowed("192.168.1.42") is True

    forbidden = [
        "192.168.1.0",  # network address
        "192.168.1.255",  # broadcast address
        "192.168.2.1",  # neighboring subnet
        "10.0.0.1",  # different private subnet
        "8.8.8.8",  # public IP
        "127.0.0.1",  # loopback
        "239.255.255.250",  # multicast
        "not-an-ip",
    ]
    for ip in forbidden:
        assert guard.is_ip_allowed(ip) is False
        with pytest.raises(SubnetViolationError):
            guard.assert_ip_allowed(ip)


def test_assert_network_allowed_enforces_containment() -> None:
    guard = SubnetGuard("192.168.1.0/24")

    assert str(guard.assert_network_allowed("192.168.1.0/24")) == "192.168.1.0/24"
    assert str(guard.assert_network_allowed("192.168.1.0/26")) == "192.168.1.0/26"

    with pytest.raises(SubnetViolationError):
        guard.assert_network_allowed("192.168.0.0/23")

    with pytest.raises(SubnetViolationError):
        guard.assert_network_allowed("192.168.2.0/24")
