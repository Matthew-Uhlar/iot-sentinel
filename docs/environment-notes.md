# Environment Notes (Windows PC and Spectrum WiFi 7 Router)

These notes capture decisions specific to the target home setup so Phases 1 and 7 work smoothly without surprises.

## Home agent on Windows PC

The Python home agent will run on a Windows PC inside the home network. Windows has a few practical differences from Linux for layer-2 network discovery:

1. **Npcap is required for raw ARP sweeps with `scapy`.** Install Npcap (from npcap.com) with "Install Npcap in WinPcap API-compatible Mode" enabled.
2. **Administrator privileges for raw sockets.** Sending raw ARP frames on Windows requires running the terminal or scheduled task with Administrator privileges.
3. **Graceful fallback and safe testing.** In Phase 1, the scanner will enforce the `ALLOWED_SUBNET` lock before touching any socket and will provide clear error messages if Npcap or elevated permissions are missing. Unit tests will run completely offline without needing raw sockets.
4. **Finding your home subnet on Windows.** Run `ipconfig` in PowerShell or Command Prompt, note your active Wi-Fi or Ethernet IPv4 address and subnet mask (for example `192.168.1.42` with mask `255.255.255.0` means `192.168.1.0/24`) and store that CIDR value only in your local git-ignored `.env` file.

## Isolation strategy with a Spectrum WiFi 7 router

Spectrum WiFi 7 routers are managed through the My Spectrum mobile app and do not expose a local web admin interface or documented LAN API for automated VLAN reassignment or client blocking.

Because of this router constraint, Phase 7 will implement a **pluggable enforcement interface** with three concrete adapters:

1. **`simulated` (Demo Mode):** Records and simulates device isolation in the public demo so interviewers can see the full request, approval, execution, audit log and one-click undo workflow safely.
2. **`pihole` (Real network DNS blocking):** If a Pi-hole instance is added on the LAN (for example in Docker or on a spare machine), approving an isolation action adds the device to a blocked group or blocks its DNS queries with one-click undo.
3. **`alert_only` (Real network default without Pi-hole):** Approving an action logs the decision in the audit trail, marks the device as flagged for manual pause in the My Spectrum app and records confirmation steps without pretending automated router blocking occurred.

Why this is a strong architectural choice: abstracting enforcement behind an interface keeps the platform decoupled from any single router brand. Adding an OpenWrt, UniFi or pfSense adapter later requires implementing one new adapter class without changing the approval workflow, Service Bus contract or dashboard.

## GitHub repository privacy checklist (Phase 0)

Before pushing to GitHub:

- Create the GitHub repository as **Private**.
- Enable **Secret scanning** and **Push protection** in GitHub repository settings.
- Confirm `.env`, `scans/` and `logs/` are untracked (`git status --ignored`).
- Keep the repository private until Phase 4 (demo mode) is finished and a full-history `gitleaks` scan reports zero leaks.
