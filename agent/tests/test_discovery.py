"""Offline unit tests for ARP table, mDNS and SSDP parsing and subnet filtering."""

from iot_sentinel_agent.discovery.arp import parse_arp_table_output
from iot_sentinel_agent.discovery.mdns import MdnsObservation, record_mdns_service_info
from iot_sentinel_agent.discovery.ssdp import parse_ssdp_response
from iot_sentinel_agent.subnet_guard import SubnetGuard


def test_parse_windows_arp_table_filters_outside_and_broadcast_entries() -> None:
    windows_output = """
Interface: 192.168.1.50 --- 0x11
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-01     dynamic
  192.168.1.25          12-34-56-78-9a-bc     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
  10.0.0.5              de-ad-be-ef-00-01     dynamic
"""
    guard = SubnetGuard("192.168.1.0/24")
    hosts = parse_arp_table_output(windows_output, guard)

    assert {(h.ip, h.mac) for h in hosts} == {
        ("192.168.1.1", "AA:BB:CC:DD:EE:01"),
        ("192.168.1.25", "12:34:56:78:9A:BC"),
    }
    assert all(h.source == "arp_cache" for h in hosts)


def test_parse_macos_and_linux_arp_formats_pad_short_octets() -> None:
    mixed_output = """
? (192.168.1.12) at a:b:c:1:2:3 on en0 ifscope [ethernet]
192.168.1.13       0x1         0x2         00:00:00:00:00:00     *        eth0
192.168.1.14       0x1         0x2         04:18:d6:10:20:30     *        eth0
"""
    guard = SubnetGuard("192.168.1.0/24")
    hosts = parse_arp_table_output(mixed_output, guard)

    assert {(h.ip, h.mac) for h in hosts} == {
        ("192.168.1.12", "0A:0B:0C:01:02:03"),
        ("192.168.1.14", "04:18:D6:10:20:30"),
    }


def test_record_mdns_service_info_filters_outside_subnet() -> None:
    guard = SubnetGuard("192.168.1.0/24")
    observations: dict[str, MdnsObservation] = {}

    record_mdns_service_info(
        observations,
        addresses=["192.168.1.30", "8.8.8.8", "fe80::1"],
        server="LivingRoom-TV.local.",
        service_type="_airplay._tcp.local.",
        service_name="LivingRoom TV._airplay._tcp.local.",
        subnet_guard=guard,
    )

    assert list(observations.keys()) == ["192.168.1.30"]
    obs = observations["192.168.1.30"]
    assert obs.hostnames == ["LivingRoom-TV.local"]
    assert obs.services == ["LivingRoom TV._airplay._tcp.local (_airplay._tcp.local)"]


def test_parse_ssdp_response_extracts_headers() -> None:
    raw = (
        b"HTTP/1.1 200 OK\r\n"
        b"CACHE-CONTROL: max-age=1800\r\n"
        b"LOCATION: http://192.168.1.18:8008/ssdp/device-desc.xml\r\n"
        b"SERVER: Linux/3.8.13 UPnP/1.0 SmartTV/2.1\r\n"
        b"ST: urn:dial-multiscreen-org:service:dial:1\r\n"
        b"USN: uuid:1234-5678\r\n\r\n"
    )
    obs = parse_ssdp_response(raw, "192.168.1.18")
    assert obs is not None
    assert obs.ip == "192.168.1.18"
    assert obs.server == "Linux/3.8.13 UPnP/1.0 SmartTV/2.1"
    assert "server=Linux/3.8.13 UPnP/1.0 SmartTV/2.1" in obs.summary()

    assert parse_ssdp_response(b"HTTP/1.1 200 OK\r\n\r\n", "192.168.1.18") is None
