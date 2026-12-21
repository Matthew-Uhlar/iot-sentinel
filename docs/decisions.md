# Architecture and Engineering Decision Log

This living document records every major language, framework, security and architecture decision made while building IoT Sentinel. A new section is added in each phase so every choice is easy to review and explain in interviews.

---

## Phase 0: Repository Setup and Safety Foundation

### D01: Five-folder monorepo layout
- **Decision:** Organize the repository into `agent/`, `platform/`, `dashboard/`, `infra/` and `docs/`.
- **Why:** Keeps the Python scanner, Java Spring Boot services, React UI, Azure infrastructure and docs cleanly separated while letting a reviewer clone one repository and run everything together with Docker Compose (Phase 3+).
- **Alternative considered:** Separate repositories per service. Rejected because cross-repo coordination adds friction for a single developer and makes local demo setup harder for interviewers.

### D02: Private repo first with manual-only GitHub Actions
- **Decision:** Keep the repository private until Phase 4 (demo mode) is finished, block `.env`, `scans/`, `logs/` and `*.tfstate` in `.gitignore` and configure `.github/workflows/secret-scan.yml` to run only via `workflow_dispatch`.
- **Why:** Prevents accidental exposure of real home network data during early development while respecting GitHub Actions credit limits by running tests and secret checks locally instead of on every push.

### D03: Pluggable enforcement design for Spectrum WiFi 7 router
- **Decision:** Plan Phase 7 isolation behind an enforcement interface supporting `simulated` (demo mode), `pihole` (DNS blocking) and `alert_only` (audit trail plus manual pause checklist).
- **Why:** Spectrum WiFi 7 routers (`SBE1V1R`) are managed through the My Spectrum app and do not expose a local LAN API. Decoupling enforcement behind an interface keeps the approval workflow honest today and allows adding OpenWrt, UniFi or pfSense adapters later without changing the platform API or queue contract.

---

## Phase 1: Python Home Network Scanner

### D04: Python 3.11+ for the local home agent (and Java 21 / Spring Boot 3 for the platform)
- **Decision:** Build the local LAN scanner in Python while keeping Java 21 and Spring Boot 3 for the entire cloud platform (`platform/`, starting in Phase 3).
- **Why:** Python has mature Layer-2 packet and multicast discovery libraries (`scapy`, `zeroconf`) and runs lightly on a Windows PC or Raspberry Pi without needing a JVM on the home machine. Meanwhile, Java 21 and Spring Boot 3 own the backend API, database, security, messaging, AI orchestration and approval workflows where Java shines.

### D05: Hard-coded RFC 1918 subnet lock in `SubnetGuard`
- **Decision:** Enforce strict IPv4 CIDR validation in `agent/iot_sentinel_agent/subnet_guard.py` using Python's `ipaddress` module, allowing only RFC 1918 private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) with a maximum width of `/22`.
- **Why:** "Only scan your own home network" is a hard safety rule. Enforcing it in code before any socket or packet call prevents misconfiguration from scanning public internet addresses or flooding huge address blocks.

### D06: Scapy Layer-2 ARP sweep with OS ARP-cache fallback
- **Decision:** Use Scapy (`Ether` + `ARP`) for primary LAN host discovery and fall back gracefully to parsing the OS ARP cache (`arp -a` or `/proc/net/arp`) with a clear warning if Npcap or Administrator rights are unavailable.
- **Why:** Many phones and IoT devices drop ICMP ping packets, whereas every IPv4 host on a LAN must respond to ARP to communicate. The fallback ensures degraded operation and clear Windows troubleshooting instead of silent failure.

### D07: Passive mDNS (`zeroconf`) and single-packet SSDP discovery
- **Decision:** Collect device hostnames and advertised services passively via Zeroconf on UDP 5353 and via a single standard SSDP `M-SEARCH` multicast packet on UDP 1900 without automatically fetching SSDP `LOCATION` URLs.
- **Why:** Smart TVs, printers, speakers and cameras broadcast useful clues on their own. Avoiding automatic HTTP fetches of device-supplied `LOCATION` URLs prevents server-side request forgery (SSRF) and keeps discovery strictly read-only.

### D08: Pure-Python rate-limited TCP connect scanner instead of shelling out to `nmap`
- **Decision:** Probe the default eight ports (`22, 23, 80, 443, 554, 1883, 8080, 8443`) using Python's `socket` and `ssl` modules paced by a custom `RateLimiter` (default 20 probes per second, capped at 100 and at most 32 ports).
- **Why:** Eliminates requiring a separate `nmap` binary on Windows, removes shell command injection surface, guarantees gentle pacing so low-power smart devices do not crash and makes unit testing fast and deterministic.

### D09: Pydantic v2 models and explicit `UntrustedText` wrapping
- **Decision:** Model all scan reports and configuration with Pydantic v2 (`ScanReport`, `DeviceRecord`, `PortObservation`) and wrap every device-supplied string (hostnames, mDNS/SSDP values, TCP banners and HTTP titles) in `UntrustedText` with control characters stripped, length capped at 512 chars and `"untrusted": true` serialized in JSON.
- **Why:** Gives Python strong contract validation comparable to Java DTOs and Bean Validation while laying down prompt-injection defense from Phase 1 before the Phase 6 AI agent ever reads device metadata.

### D10: Constructor-style dependency injection and offline `pytest` suite
- **Decision:** Inject discovery, port-scanning, clock and sleep functions into `NetworkScanner` and `RateLimiter` so all tests run offline without opening sockets.
- **Why:** Mirrors constructor injection in Spring Boot, runs the entire suite in under one second and lets CI or local developers verify safety locks without sending a single packet.

---

## Phase 2: MAC OUI Vendor Lookup, Fingerprinting and Risk Rules

### D11: Pure-Python `netaddr` for offline IEEE OUI lookups plus optional CSV override
- **Decision:** Use `netaddr` (pure Python, bundled official IEEE OUI registry) wrapped in `OuiLookup` (`agent/iot_sentinel_agent/oui.py`), with support for a local `--oui-file` IEEE `oui.csv` override.
- **Why:** Works completely offline without hitting rate-limited external APIs on every scan, requires zero C compiler extensions (so it installs cleanly on Windows Python 3.14 as well as Linux) and still lets operators refresh vendors from an official IEEE CSV whenever desired.
- **Alternative considered:** Shipping a hand-curated dictionary of 50 vendors or calling an online MAC API. Hand-curated tables miss too many real devices and online APIs leak home MAC addresses to third parties.

### D12: Explicit locally administered (randomized) MAC detection
- **Decision:** Inspect bit 1 (`0x02`) of the first MAC octet before calling the IEEE OUI registry. When set, flag `mac_randomized = true` and return `vendor = null`.
- **Why:** Observed directly on the real Phase 1 home scan (phones, tablets and modern router interfaces use randomized MACs). Checking the IEEE locally administered bit prevents false OUI misses or bogus vendor labels and explains clearly why some devices have no manufacturer string.

### D13: Evidence-weighted deterministic device classifier with explainable reasons
- **Decision:** Classify devices in `fingerprint.py` by combining additive evidence weights from MAC vendor, hostname keywords, mDNS service types, SSDP headers, open ports, HTTP page titles and gateway `.1` position, returning `device_type`, `type_confidence` (`0.0` to `0.99`) and `fingerprint_reasons`.
- **Why:** No single signal is reliable on its own (for example a phone with a randomized MAC has no vendor but may advertise an `iPhone` hostname). Recording the exact matched reasons makes every classification transparent in the dashboard and easy to audit.

### D14: Deterministic rule-based risk engine separated from future AI judgment
- **Decision:** Score risks in `risk.py` with explicit rules (`telnet_open`, `unencrypted_admin_page`, `upnp_exposed`, `plaintext_iot_protocol`, `unknown_device`, `newly_appeared_device`, `legacy_firmware_banner` and `versioned_software_banner`) capped at 0 to 100 and mapped to `low`, `medium`, `high` or `critical`.
- **Why:** Core security facts must be repeatable, fast and free of LLM hallucinations. Distinguishing plain HTTP without HTTPS (or with an admin title) from HTTPS-accompanied redirect ports avoids false medium alarms on routers that redirect port 80 to 443, while extracting versioned banners (`lighttpd/1.4.59`, `Boa/0.94.14rc21`) hands structured inputs to the Phase 6 AI agent for NVD CVE lookup.

### D15: Stateless baseline comparison via `--baseline` before Phase 3 PostgreSQL persistence
- **Decision:** Support passing a prior JSON scan file via `--baseline` so Phase 2 can immediately detect and alert on newly appeared devices (`is_new_device` and `ScanAlert`) by comparing stable MAC identities.
- **Why:** Delivers the full Phase 2 rule set today in the standalone CLI while aligning directly with Phase 3 where PostgreSQL `device.first_seen` takes over baseline tracking automatically.
