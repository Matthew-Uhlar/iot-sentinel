# Home Agent (`agent/`)

*Status: Phases 1 and 2 implemented (home discovery, IEEE OUI vendor lookup, device fingerprinting and deterministic risk scoring). Demo mode and command execution are planned for Phases 4 and 7.*

The home agent runs locally inside your home LAN, discovers connected devices using gentle read-only techniques, classifies each device with a confidence score, evaluates deterministic risk rules and outputs a validated JSON scan report.

## Language and libraries used (and why)

- **Python 3.11+:** Python has mature, cross-platform networking libraries and runs easily on a Windows PC, Linux host or Raspberry Pi without needing a JVM on the home machine.
- **Pydantic v2 (`pydantic`):** Enforces strict data schemas for configuration and JSON scan reports (`ScanReport`, `DeviceRecord`, `PortObservation`, `RiskFinding`, `ScanAlert` and `UntrustedText`). This gives Python the same explicit contract guarantees that Java DTOs and Bean Validation provide in Spring Boot.
- **Scapy (`scapy`):** Performs Layer-2 ARP sweeps (`Ether` + `ARP`). Many phones and smart devices ignore ICMP pings, whereas every IPv4 device on a LAN must answer ARP. When raw sockets or Npcap are unavailable, the agent falls back to reading the OS ARP cache and logs a warning.
- **Zeroconf (`zeroconf`):** Listens passively for mDNS / Bonjour announcements on UDP 5353 so smart TVs, printers, speakers and cameras share their names and service types without active probing.
- **`netaddr`:** Pure-Python networking library that bundles the official IEEE OUI registry offline (zero external API calls and zero C compiler extensions, so it installs cleanly on Windows Python 3.14 as well as Linux). Wrapped in `oui.py`, which checks the IEEE locally administered bit (`0x02`) first to flag randomized MAC addresses accurately and supports optional `--oui-file` CSV overrides.
- **Python standard library (`ipaddress`, `socket`, `ssl`, `threading`):**
  - `ipaddress` powers `SubnetGuard`, which locks all scans to a private RFC 1918 subnet no wider than `/22`.
  - `socket` and `ssl` handle SSDP/UPnP multicast discovery and gentle TCP connect checks on the default port list (`22, 23, 80, 443, 554, 1883, 8080, 8443`). Using Python sockets directly avoids external `nmap` binary dependencies on Windows, eliminates shell command injection risk and enforces exact rate limits and timeouts.
- **`python-dotenv`:** Loads `ALLOWED_SUBNET` and local settings from a git-ignored `.env` file so home network details never enter source control.
- **`pytest`:** Runs fast offline unit tests (including saved synthetic device fixtures in `tests/fixtures/sample_devices.json`) covering the subnet lock, parsers, OUI lookup, fingerprinting and every risk rule without sending real network packets.

## Fingerprinting and deterministic risk rules (Phase 2)

- **MAC OUI and randomized MAC check (`oui.py`):** Resolves manufacturers offline from the first 3 bytes of the MAC address and marks locally administered MACs (`mac_randomized: true`) instead of producing false vendor matches.
- **Evidence-weighted classifier (`fingerprint.py`):** Combines MAC vendor, hostname patterns, mDNS service types, SSDP headers, open ports, HTTP titles and gateway `.1` position into a device type (`camera`, `tv`, `printer`, `phone`, `laptop`, `desktop`, `smart_plug`, `router`, `smart_speaker`, `iot_hub` or `unknown`), a confidence score (`0.0` to `0.99`), human-readable reasons and extracted software banner hints.
- **Rule-based risk scoring (`risk.py`):** Scores each device from 0 to 100 (`low`, `medium`, `high` or `critical`) using transparent deterministic rules:
  - `telnet_open` (high, +45)
  - `unencrypted_admin_page` (medium, +25)
  - `upnp_exposed` (medium, +20)
  - `plaintext_iot_protocol` for RTSP 554 or MQTT 1883 (medium, +20)
  - `unknown_device` (medium, +20)
  - `newly_appeared_device` compared against `--baseline` (medium + alert, +15)
  - `legacy_firmware_banner` (medium, +25) and `versioned_software_banner` (low, +10), both flagged for Phase 6 NVD CVE lookup

## Safety controls enforced in code

- **Hard subnet lock (`subnet_guard.py`):** Refuses public IP ranges, link-local ranges, subnets broader than `/22` and any host IP outside `ALLOWED_SUBNET`. Every discovery parser and port probe checks `SubnetGuard` before touching a socket or recording a host.
- **Gentle rate limiting (`rate_limiter.py`):** Spaces TCP probes using a configurable rate limit (default 20 probes per second, capped at 100) and limits the scan list to at most 32 ports.
- **Read-only checks only:** No exploits, no credential tests and no automatic fetching of SSDP `LOCATION` URLs.
- **Untrusted device text (`UntrustedText`):** Hostnames, mDNS records, SSDP headers, TCP banners, software hints and HTTP `<title>` values have control characters stripped, length capped at 512 characters and `"untrusted": true` attached in JSON so downstream services and the Phase 6 AI agent treat them safely.

## Running on a Windows PC

1. Pull the latest changes and update dependencies inside `agent\`:
   ```powershell
   cd C:\Users\Matt\iot-sentinel
   git pull
   cd agent
   .\.venv\Scripts\python.exe -m pip install -e ".[dev]"
   .\.venv\Scripts\pytest.exe
   ```
2. Open PowerShell **as Administrator** and run a fingerprinted, risk-scored scan (optionally passing your previous scan as `--baseline` to flag newly appeared devices):
   ```powershell
   .\.venv\Scripts\iot-sentinel-agent.exe --env-file ..\.env --baseline ..\scans\first-scan.json --output ..\scans\second-scan.json
   ```
   Optional flags:
   - `--skip-ports` to run discovery and OUI/hostname classification without port checks
   - `--oui-file path\to\oui.csv` to layer in a custom or refreshed official IEEE OUI CSV
   - `--subnet 192.168.1.0/24` to override `ALLOWED_SUBNET` for a single run
