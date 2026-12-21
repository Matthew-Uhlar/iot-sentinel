# IoT Sentinel

*Working name. Status: Phases 0 through 3 complete (Python home scanner verified live on Windows; Java 21 / Spring Boot 3 API verified with JUnit, Mockito and PostgreSQL 16 Testcontainers; React TypeScript dashboard built). Phase 4 (demo mode) is next.*

IoT Sentinel is an agentless home network visibility and segmentation tool. A lightweight local agent discovers and fingerprints every device on your home network, a Java and Spring Boot platform scores device risk, an AI agent investigates vulnerabilities using read-only tools and guardrails and risky IoT devices are isolated only after explicit human approval.

## Current status

This project is being built in phases so each milestone ends with working, testable code:

| Phase | Goal | Status |
| --- | --- | --- |
| Phase 0 | Repository setup, folder layout, safety rules and secret scanning | Complete |
| Phase 1 | Python home scanner with subnet lock, ARP/mDNS/SSDP discovery and gentle port scanning | Complete (verified live on Windows PC) |
| Phase 2 | MAC OUI vendor lookup, device fingerprinting and rule-based risk scoring | Complete (verified with offline fixture tests) |
| Phase 3 | Spring Boot API, PostgreSQL schema, React dashboard and Docker Compose | Complete (verified with Testcontainers and Vite build) |
| Phase 4 | Demo mode with simulated network and planted security issues | Next |
| Phase 5 | Azure deployment (Container Apps, Service Bus, PostgreSQL, Key Vault and Entra ID) | Planned |
| Phase 6 | Guardrailed AI investigation agent with NVD CVE lookup and evaluation suite | Planned |
| Phase 7 | Approval-gated isolation (Pi-hole DNS blocking, alert-only and simulated demo enforcement) | Planned |
| Phase 8 | Security hardening, load testing and portfolio documentation | Planned |

## Safety rules

These rules govern every line of code in this repository and are enforced in code rather than left as conventions:

1. **Only your own network.** The scanner refuses any IP address outside your configured `ALLOWED_SUBNET`. Both the local agent and the platform enforce this check.
2. **Detect, never attack.** No exploits, no password guessing, no brute force and no denial-of-service checks. The scanner only reads information that devices already expose.
3. **Gentle scanning.** Scans use strict rate limits and a short port list by default so lightweight smart home devices do not crash under heavy traffic.
4. **Human approval for any change.** Rules and the AI agent can propose isolating or blocking a device, but only an explicit approval action in the dashboard executes a command.
5. **No real data in public.** Secrets stay in git-ignored `.env` files locally and Azure Key Vault in the cloud. Any public repository, demo environment or screenshot uses simulated data from demo mode only.
6. **Device data is untrusted input.** Hostnames, service banners and web page titles come from network devices and are treated as untrusted data everywhere, including inside prompts sent to the AI model, to defend against prompt injection.

## Planned architecture

IoT Sentinel is split into two halves:

- **Home agent (`agent/`):** Runs locally on a Windows PC (or Linux/Raspberry Pi) inside the home network because a cloud service cannot see private LAN traffic. It makes outbound-only connections so no router ports ever need to be opened.
- **Cloud platform (`platform/`, `dashboard/`, `infra/`):** Stores scan history in PostgreSQL, evaluates deterministic risk rules, runs a read-only AI investigation agent behind strict guardrails, serves the React dashboard and queues approved isolation commands back to the home agent through Azure Service Bus.

See [docs/architecture.md](docs/architecture.md) for the planned data flow, tech stack and table layout. See [docs/environment-notes.md](docs/environment-notes.md) for Windows PC agent notes and router isolation constraints. See [docs/decisions.md](docs/decisions.md) for the phase-by-phase engineering decision log.

## Repository layout

```text
iot-sentinel/
├── agent/                  # Python home network scanner and command runner (Phase 1+)
├── platform/               # Java 21 / Spring Boot 3 services (Phase 3+)
├── dashboard/              # React / TypeScript / Vite web UI (Phase 3+)
├── infra/                  # Azure deployment scripts and IaC (Phase 5+)
├── docs/                   # Architecture notes, environment notes and design decisions
├── .github/workflows/      # Manual CI workflows (Gitleaks secret scan via workflow_dispatch)
├── .env.example            # Safe template for local environment variables
└── .gitignore              # Blocks secrets, scan dumps, logs and Terraform state
```

## Local setup (Phase 0)

1. Copy `.env.example` to `.env` on your local machine:
   ```bash
   cp .env.example .env
   ```
2. Set `ALLOWED_SUBNET` in `.env` to your own home subnet (for example `192.168.1.0/24`). Never commit `.env`.
3. Keep the repository **private** until Phase 4 (demo mode) is complete and a full-history `gitleaks` scan passes cleanly.
4. On GitHub, enable **Secret scanning** and **Push protection** under repository Settings > Code security and analysis.
