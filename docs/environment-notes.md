# Environment Notes (Windows PC and ISP-Managed Router)

Practical notes for running the home agent on a Windows machine and handling consumer routers without local control APIs.

## Home agent on Windows PC

Running layer-2 discovery on Windows has a few differences compared to Linux:

1. **Npcap is required for raw ARP sweeps with `scapy`.** Install Npcap (from npcap.com) with "Install Npcap in WinPcap API-compatible Mode" enabled.
2. **Administrator privileges for raw sockets.** Sending raw ARP frames on Windows requires an elevated terminal or scheduled task.
3. **Graceful fallback and offline testing.** The scanner enforces the `ALLOWED_SUBNET` lock before opening any socket and falls back to parsing the OS ARP cache if Npcap or elevated permissions are unavailable. Unit tests run completely offline without raw sockets.
4. **Finding your home subnet on Windows.** Run `ipconfig`, note your active Wi-Fi/Ethernet IPv4 address and subnet mask (for example `192.168.1.42` with mask `255.255.255.0` -> `192.168.1.0/24`), and set `ALLOWED_SUBNET` in your git-ignored `.env` file.

## Isolation strategy with an ISP-managed router

Many ISP-managed routers expose only a mobile app and have no local LAN API for VLAN reassignment or client blocking. To handle this cleanly, isolation runs behind a pluggable `DeviceEnforcer` interface with three adapters:

1. **`simulated` (Demo Mode):** Records and simulates device isolation in public demos so the full request, approval, execution, audit log, and one-click undo flow can be tested safely.
2. **`pihole` (Real network DNS blocking):** Adds/removes the device in a Pi-hole v6 blocked DNS group with one-click undo.
3. **`alert_only` (Real network default without Pi-hole):** Logs the approved decision in the audit trail and provides manual pause/unpause steps for the router's mobile app without pretending automated router blocking occurred.

Abstracting enforcement behind an interface keeps the platform decoupled from any router vendor—adding an OpenWrt, UniFi, or pfSense adapter only requires implementing one new class.

## Repository privacy checklist

- Keep `.env`, `scans/`, and `logs/` git-ignored (`git status --ignored`).
- Enable GitHub Secret scanning and Push protection.
- Run a full-history `gitleaks` check using `.gitleaks.toml` before publishing any changes.
