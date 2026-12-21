# IoT Sentinel

*Working name. Status: Phases 0 through 7 complete. The public Demo environment is deployed and verified live on Azure Container Apps + Azure Service Bus. Phase 8 (hardening, load testing and portfolio polish) is next.*

IoT Sentinel is an agentless home network visibility and segmentation tool. A lightweight local agent discovers and fingerprints every device on your home network, a Java and Spring Boot platform scores device risk, an AI agent investigates vulnerabilities using read-only tools and guardrails and risky IoT devices are isolated only after explicit human approval.

## Current status

This project is being built in phases so each milestone ends with working, testable code:

| Phase | Goal | Status |
| --- | --- | --- |
| Phase 0 | Repository setup, folder layout, safety rules and secret scanning | Complete |
| Phase 1 | Python home scanner with subnet lock, ARP/mDNS/SSDP discovery and gentle port scanning | Complete (verified live on Windows PC) |
| Phase 2 | MAC OUI vendor lookup, device fingerprinting and rule-based risk scoring | Complete (verified with offline fixture tests) |
| Phase 3 | Spring Boot API, PostgreSQL schema, React dashboard and Docker Compose | Complete (verified with Testcontainers and live Windows scan) |
| Phase 4 | Demo mode with simulated 25-device network, planted issues and full-history secret scan | Complete (verified with agent tests and Gitleaks) |
| Phase 5 | Azure deployment (Container Apps, Service Bus, Key Vault, Entra ID and Bicep IaC) | Complete (Demo deployed & verified live in Azure `westus3`) |
| Phase 6 | Guardrailed AI investigation agent with NVD CVE lookup, trace logging and evaluation suite | Complete (100% recall/precision on 18-device eval suite) |
| Phase 7 | Approval-gated isolation (Approve/Reject/Undo UI, Service Bus commands and pluggable enforcers) | Complete (verified with Testcontainers RBAC & 67 agent tests) |
| Phase 8 | Security hardening, load testing and portfolio documentation | Next |

## Try the live local demo (zero real network data)

Anyone can clone this repository and run the complete stack locally in **Demo Mode** (25 synthetic home devices, planted security problems and overnight new-device alerts):

```bash
git clone https://github.com/Matthew-Uhlar/iot-sentinel.git
cd iot-sentinel
docker compose up --build
```

Open `http://localhost:3000` in your browser and sign in with one of the local demo accounts:

| Role | Username | Password | Permissions |
| --- | --- | --- | --- |
| Admin | `admin` | `admin-local-dev` | View devices, findings and alerts; acknowledge alerts; update device and finding statuses |
| Viewer | `viewer` | `viewer-local-dev` | Read-only access across devices, findings and alerts |

- Swagger / OpenAPI interactive docs run at `http://localhost:8080/swagger-ui.html`.
- The `demo-agent` container runs once on startup (`DEMO_MODE=true`), uploading two deterministic synthetic scans (`demo-seed-wave-1` with 23 devices and `demo-seed-wave-2` with 25 devices) so scan history and `new_device` alerts populate automatically without touching your real LAN.
- To stop and wipe demo data later: `docker compose down -v`.

### Running against your real home network (private mode)

1. Copy `.env.example` to `.env` and set `ALLOWED_SUBNET` to your own home subnet (plus strong passwords for `ADMIN_PASSWORD`, `VIEWER_PASSWORD`, `AGENT_API_TOKEN` and `JWT_SECRET`). Never commit `.env`.
2. Start only the platform stack (skipping `demo-agent`):
   ```bash
   docker compose up --build -d postgres platform dashboard
   ```
3. Run the Python home agent with Administrator privileges on your home machine using `--real --upload` (see [agent/README.md](agent/README.md)).

## Safety rules

These rules govern every line of code in this repository and are enforced in code rather than left as conventions:

1. **Only your own network.** The scanner refuses any IP address outside your configured `ALLOWED_SUBNET`. Both the local agent and the platform enforce this check.
2. **Detect, never attack.** No exploits, no password guessing, no brute force and no denial-of-service checks. The scanner only reads information that devices already expose.
3. **Gentle scanning.** Scans use strict rate limits and a short port list by default so lightweight smart home devices do not crash under heavy traffic.
4. **Human approval for any change.** Rules and the AI agent can propose isolating or blocking a device, but only an explicit approval action in the dashboard executes a command.
5. **No real data in public.** Secrets stay in git-ignored `.env` files locally and Azure Key Vault in the cloud. Any public repository, demo environment or screenshot uses simulated data from demo mode only.
6. **Device data is untrusted input.** Hostnames, service banners and web page titles come from network devices and are treated as untrusted data everywhere, including inside prompts sent to the AI model, to defend against prompt injection.

## Architecture

IoT Sentinel is split into two halves:

- **Home agent (`agent/`):** Runs locally on a Windows PC (or Linux/Raspberry Pi) inside the home network because a cloud service cannot see private LAN traffic. It makes outbound-only connections so no router ports ever need to be opened.
- **Cloud platform (`platform/`, `dashboard/`, `infra/`):** Stores scan history in PostgreSQL, evaluates deterministic risk rules, runs a read-only AI investigation agent behind strict guardrails, serves the React dashboard and queues approved isolation commands back to the home agent through Azure Service Bus.

See [docs/architecture.md](docs/architecture.md) for the data flow, tech stack and table layout. See [docs/environment-notes.md](docs/environment-notes.md) for Windows PC agent notes and router isolation constraints. See [docs/decisions.md](docs/decisions.md) for the phase-by-phase engineering decision log.

## Repository layout

```text
iot-sentinel/
├── agent/                  # Python home network scanner, OUI/risk engine and Demo Mode
├── platform/               # Java 21 / Spring Boot 3 API, Flyway migrations and Testcontainers tests
├── dashboard/              # React / TypeScript / Vite security console and Nginx proxy
├── infra/                  # Azure deployment scripts and IaC (Phase 5+)
├── docs/                   # Architecture notes, environment notes and decision log
├── .github/workflows/      # Manual CI workflows (Gitleaks and build/test via workflow_dispatch)
├── docker-compose.yml      # Local PostgreSQL, platform, dashboard and demo-agent stack
├── .gitleaks.toml          # Full-history secret scan configuration
├── .env.example            # Safe template for local environment variables
└── .gitignore              # Blocks secrets, scan dumps, logs and Terraform state
```

## Recording a public demo GIF or video

Always confirm the amber **Demo Mode** badge is visible in the top bar before recording any screenshots, GIFs or videos so zero real home network data is ever captured:

1. Start fresh with `docker compose down -v && docker compose up --build -d`.
2. Sign in at `http://localhost:3000` as `admin` / `admin-local-dev`.
3. Walk through the risk summary cards, filter by `Critical` / `Camera`, open `Front-Door-Camera.local` to show the Telnet + Boa + RTSP findings and "Untrusted device text" badges, switch to **Alerts** and acknowledge a `new_device` alert.
