# Home Agent (`agent/`)

*Status: Phase 1 (home network scanner) implemented and covered by offline unit tests. Fingerprinting, risk rules, demo mode and command execution are planned for Phases 2, 4 and 7.*

The home agent runs locally inside your home LAN, discovers connected devices using gentle read-only techniques and outputs a validated JSON scan report.

## Language and libraries used (and why)

- **Python 3.11+:** Python has mature, cross-platform networking libraries and runs easily on a Windows PC, Linux host or Raspberry Pi without needing a JVM on the home machine.
- **Pydantic v2 (`pydantic`):** Enforces strict data schemas for configuration and JSON scan reports (`ScanReport`, `DeviceRecord`, `PortObservation` and `UntrustedText`). This gives Python the same explicit contract guarantees that Java DTOs and Bean Validation provide in Spring Boot.
- **Scapy (`scapy`):** Performs Layer-2 ARP sweeps (`Ether` + `ARP`). Many phones and smart devices ignore ICMP pings, whereas every IPv4 device on a LAN must answer ARP. When raw sockets or Npcap are unavailable, the agent falls back to reading the OS ARP cache and logs a warning.
- **Zeroconf (`zeroconf`):** Listens passively for mDNS / Bonjour announcements on UDP 5353 so smart TVs, printers, speakers and cameras share their names and service types without active probing.
- **Python standard library (`ipaddress`, `socket`, `ssl`, `threading`):**
  - `ipaddress` powers `SubnetGuard`, which locks all scans to a private RFC 1918 subnet no wider than `/22`.
  - `socket` and `ssl` handle SSDP/UPnP multicast discovery and gentle TCP connect checks on the default port list (`22, 23, 80, 443, 554, 1883, 8080, 8443`). Using Python sockets directly avoids external `nmap` binary dependencies on Windows, eliminates shell command injection risk and enforces exact rate limits and timeouts.
- **`python-dotenv`:** Loads `ALLOWED_SUBNET` and local settings from a git-ignored `.env` file so home network details never enter source control.
- **`pytest`:** Runs fast offline unit tests for the subnet scope lock, parsers, rate limiter and JSON report format without sending real network packets.

## Safety controls enforced in code

- **Hard subnet lock (`subnet_guard.py`):** Refuses public IP ranges, link-local ranges, subnets broader than `/22` and any host IP outside `ALLOWED_SUBNET`. Every discovery parser and port probe checks `SubnetGuard` before touching a socket or recording a host.
- **Gentle rate limiting (`rate_limiter.py`):** Spaces TCP probes using a configurable rate limit (default 20 probes per second, capped at 100) and limits the scan list to at most 32 ports.
- **Read-only checks only:** No exploits, no credential tests and no automatic fetching of SSDP `LOCATION` URLs.
- **Untrusted device text (`UntrustedText`):** Hostnames, mDNS records, SSDP headers, TCP banners and HTTP `<title>` values have control characters stripped, length capped at 512 characters and `"untrusted": true` attached in JSON so downstream services and the Phase 6 AI agent treat them safely.

## Running on a Windows PC

1. Install **Python 3.11+** and **Npcap** (from npcap.com, with "Install Npcap in WinPcap API-compatible Mode" checked).
2. Create a local virtual environment and install dependencies:
   ```powershell
   cd agent
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -e ".[dev]"
   ```
3. Copy `.env.example` at the repo root to `.env` and set `ALLOWED_SUBNET` to your home subnet (check `ipconfig` in PowerShell). Never commit `.env`.
4. Open PowerShell **as Administrator** (required by Windows for raw ARP sweeps) and run:
   ```powershell
   python -m iot_sentinel_agent
   ```
   Optional flags:
   - `--skip-ports` to run ARP, mDNS and SSDP discovery only
   - `--output ..\scans\latest.json` to save output inside the git-ignored `scans/` folder
   - `--subnet 192.168.1.0/24` to override `ALLOWED_SUBNET` for a single run

## Running offline tests

```bash
cd agent
pytest
```
