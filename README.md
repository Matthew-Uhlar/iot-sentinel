# IoT Sentinel

*Agentless home network visibility, guardrailed AI vulnerability investigation and approval-gated IoT isolation.*

IoT Sentinel discovers and fingerprints every device on a home LAN without installing software on smart-home hardware, scores deterministic exposure risks in Java and Spring Boot, investigates high-risk devices with a read-only tool-calling AI agent backed by NIST NVD CVE lookups and isolates risky devices only after explicit human admin approval with one-click undo.

- **Live Public Azure Demo (Synthetic Data Only):** [Open Demo Dashboard](https://ca-iotsentinel-demo-dashboard.victoriousground-8dc2fc1f.westus3.azurecontainerapps.io)
  - Demo accounts: `admin` / `admin-local-dev` (full review, AI investigation, approve and undo) or `viewer` / `viewer-local-dev` (read-only)
  - Runs 100% synthetic devices (`Demo Mode` badge visible in the top bar; zero real home network data)

## System Architecture

```mermaid
flowchart LR
    subgraph HomeLAN["Home Network (Private RFC 1918 Subnet)"]
        Devices["Smart Home Devices<br/>Cameras, TVs, Plugs, Router"]
        Agent["Python 3 Home Agent<br/>ARP, mDNS, SSDP, Gentle TCP,<br/>Offline IEEE OUI & Risk Rules"]
        Enforcers["Pluggable Enforcers<br/>Simulated, Pi-hole v6, Alert-Only"]
        Devices -->|"Read-only LAN discovery"| Agent
        Enforcers -->|"Approved & reversible only"| Devices
    end

    subgraph AzureCloud["Azure Container Apps (Workload Profiles Consumption)"]
        SBScan["Azure Service Bus<br/>scan-reports queue"]
        SBCmd["Azure Service Bus<br/>commands queue"]
        KV["Azure Key Vault<br/>Managed Identity RBAC"]
        Platform["Java 21 / Spring Boot 3 Platform<br/>REST API, RBAC, Rate Limits,<br/>Guardrailed AI Agent"]
        DB[("PostgreSQL 16<br/>Flyway + JSONB")]
        NVD["NIST NVD CVE 2.0 API<br/>Cached & Rate-Limited"]
        Dash["React / TypeScript Dashboard<br/>Nginx HTTP/1.1 + CSP Headers"]

        Agent -->|"Outbound AMQP/WS 443<br/>Send-only SAS"| SBScan
        SBScan -->|"Managed Identity"| Platform
        KV -.->|"Key Vault secret references"| Platform
        Platform <--> DB
        Platform <-->|"Read-only CVE lookup"| NVD
        Dash <-->|"Internal HTTPS + Live SSE"| Platform
        Platform -->|"Human-approved only"| SBCmd
        SBCmd -->|"Outbound AMQP/WS 443<br/>Listen-only SAS"| Enforcers
    end
```

## Verified Build Status (Phases 0 to 8)

| Phase | Scope | Verification |
| --- | --- | --- |
| Phase 0 | Monorepo layout, safety guardrails, `.gitignore` and manual CI workflows | Complete |
| Phase 1 | Python subnet-locked scanner (ARP, mDNS, SSDP, gentle rate-limited TCP + banners) | Complete (verified live on Windows PC) |
| Phase 2 | Offline IEEE MAC OUI lookup, randomized MAC detection, 11-type fingerprinting and risk rules | Complete (verified with fixture test suite) |
| Phase 3 | Java 21 / Spring Boot 3 API, PostgreSQL 16 + Flyway, React + TypeScript UI and Docker Compose | Complete (verified locally and via Testcontainers) |
| Phase 4 | Deterministic 25-device synthetic Demo Mode, overnight arrivals and full-history Gitleaks scan | Complete (verified with zero leaks) |
| Phase 5 | Azure Container Apps (Workload Profiles), Service Bus, Key Vault, Entra ID and Bicep IaC | Complete (Demo deployed and live in Azure `westus3`) |
| Phase 6 | Guardrailed AI investigation agent (`mock`, Anthropic Claude, Azure OpenAI) + NVD CVE lookup | Complete (100% recall and precision on 18-device eval) |
| Phase 7 | Human-in-the-loop Approve, Reject and One-Click Undo workflow + pluggable enforcers | Complete (verified with RBAC integration and unit tests) |
| Phase 8 | Sliding-window rate limits, CSP/security headers, 220-device load test and portfolio docs | Complete (all suites green) |

## Verification & Benchmark Scorecard

All numbers below are measured directly against the repository's automated tests (never mocked away on the database layer):

| Metric | Measured Result | How It Was Verified |
| --- | --- | --- |
| Java / Spring Boot automated tests | **28 / 28 passing** | `mvn test` with real PostgreSQL 16 Testcontainers |
| Python home agent automated tests | **67 / 67 passing** | `pytest` covering subnet lock, OUI, risk, Service Bus and enforcers |
| AI agent vulnerability recall | **100.0% (10 / 10 planted issues)** | `AgentEvaluationTest` over an 18-device PostgreSQL network |
| AI agent precision / clean false alarms | **100.0% precision / 0 false alarms** | 8 clean devices plus an adversarial prompt-injection banner device |
| 220-device single-scan ingestion | **3,471 ms (63.4 devices/sec)** | `IngestionLoadTest` against real PostgreSQL 16 |
| Idempotent duplicate scan replay | **81 ms (0 duplicate rows)** | Re-posting identical `external_scan_id` |
| Summary + 50-device paginated query | **594 ms** | `GET /api/summary` + `GET /api/devices?size=50` on 220 devices |
| Frontend dependency vulnerabilities | **0 vulnerabilities** | `npm audit --audit-level=moderate` |
| Full-history secret scan | **0 leaks found** | Official `zricethezav/gitleaks` across full git history |

## Safety Rules Enforced in Code

1. **Strict private subnet lock:** Both [`SubnetGuard`](agent/iot_sentinel_agent/subnet_guard.py) (Python) and [`SubnetGuardService`](platform/src/main/java/com/matthewuhlar/iotsentinel/security/SubnetGuardService.java) (Java) refuse any public IP, loopback, link-local, overly broad CIDR or address outside `ALLOWED_SUBNET`.
2. **Detect, never attack:** Zero exploits, zero credential guessing, zero brute force and zero denial-of-service probes. Gentle pacing caps TCP checks by default.
3. **Human approval for any network change:** The AI agent has no execution tool and can only propose an action (`status = pending`). Only an authenticated `ROLE_ADMIN` user can approve, reject or undo; both `VIEWER` users and the `X-Agent-Token` receive `403 Forbidden` on decision endpoints.
4. **Prompt-injection defense in depth:** All device-supplied hostnames, service banners and HTTP titles are sanitized, truncated, wrapped in `[UNTRUSTED_DEVICE_DATA]...[/UNTRUSTED_DEVICE_DATA]` delimiters with explicit system prompt warnings and rendered in "Untrusted device text" boxes in the UI.
5. **Hard public/private data boundary:** Secrets stay in git-ignored `.env` files locally and Azure Key Vault secret references in the cloud. Every public environment and screenshot uses deterministic synthetic data from Demo Mode.
6. **Abuse & cost controls:** Per-IP sliding-window rate limits (`429 Too Many Requests`) guard `/api/auth/login`, `/api/scans` and `/api/agent/**`; the AI agent enforces per-run step/token caps plus a daily PostgreSQL-backed token budget; Bicep provisions a monthly Azure Consumption Budget alert at \$10 USD.

## Quickstart: Run Locally in 30 Seconds (Demo Mode)

Clone the repository and run the full stack with synthetic data (never touches your real LAN):

```bash
git clone https://github.com/Matthew-Uhlar/iot-sentinel.git
cd iot-sentinel
docker compose up --build
```

Open `http://localhost:3000` and sign in with `admin` / `admin-local-dev` (or `viewer` / `viewer-local-dev`):

1. Review the 25 synthetic devices, 29 rule findings and 6 alerts (including overnight arrivals).
2. Click `Front-Door-Camera.local` and click **Investigate with AI** to run the multi-step CVE lookup and see the full tool trace.
3. Open the **Actions** tab (or scroll to **Actions & Approvals** inside the device drawer), click **Approve & Execute** to isolate the simulated device and then test **One-Click Undo**.
4. Swagger / OpenAPI docs run at `http://localhost:8080/swagger-ui.html`.
5. Run the 220-device HTTP ingestion benchmark anytime with `python3 infra/scripts/load-test-200.py`.
6. Stop and wipe demo volumes with `docker compose down -v`.

### Running Against Your Own Home Network (Private Mode)

1. Copy `.env.example` to `.env`, set `ALLOWED_SUBNET` to your home CIDR and replace all local dev passwords and tokens (`.env` is git-ignored).
2. Start only the platform containers without `demo-agent`:
   ```bash
   docker compose up --build -d postgres platform dashboard
   ```
3. Run the Python home agent on a local machine inside your LAN with `--real --upload` (see [agent/README.md](agent/README.md)).
4. For Azure cloud deployment (`demo` or `private` with Microsoft Entra ID MFA), see [infra/README.md](infra/README.md).

## Key Engineering Decisions & Lessons Learned

Every architectural decision across all eight phases is recorded in [docs/decisions.md](docs/decisions.md) (**D01 through D49**). Highlights from building and deploying this end to end:

- **Azure for Students real-world constraints:** Deploying on a real \$100 Azure for Students subscription surfaced four genuine platform constraints that shaped the Bicep IaC: regional allowlist policies (`westus3` selected), PostgreSQL Flexible Server SKU quota restrictions (solved with a parameterized `useManagedPostgres` toggle defaulting to an in-pod PostgreSQL 16 sidecar for the student demo while keeping Managed PostgreSQL one flag away), Azure Container Apps defaulting new environments to Express mode (solved by pinning `environmentMode: 'WorkloadProfiles'` with the serverless `Consumption` profile to keep Key Vault secret references and sidecars) and ACR Tasks being disabled on student credits (solved via local `--platform linux/amd64` Docker builds pushed through keyless `az acr login`).
- **Nginx HTTP/1.1 & CORS proxy alignment:** Azure Container Apps' internal Envoy ingress rejects Nginx's default HTTP/1.0 upstream requests with `426 Upgrade Required`. Forwarding a browser `Origin` header after rewriting `Host` also triggers Spring Security CORS rejections. Pinning `proxy_http_version 1.1;` and stripping `Origin` on the internal `/api/` proxy resolved both cleanly.
- **Designing around real consumer routers:** Many ISP-managed consumer routers, including the one on my home network, expose no local LAN control API. Rather than faking router integration, Phase 7 uses a pluggable `DeviceEnforcer` interface with `AlertOnlyEnforcer` (step-by-step manual pause and unpause checklist), `PiholeEnforcer` (real Pi-hole v6 DNS group isolation) and `SimulatedEnforcer` (Demo Mode).
- **MAC randomization:** Modern phones and laptops set the IEEE locally administered bit (`0x02`), which makes OUI vendor lookups unreliable. The fingerprinting engine explicitly detects randomized MACs and falls back to mDNS, SSDP and reverse DNS signals instead of mislabeling vendors.

## Repository Layout

```text
iot-sentinel/
├── agent/                  # Python 3 scanner, OUI/risk engine, Demo Mode, Service Bus & pluggable enforcers
├── platform/               # Java 21 / Spring Boot 3 API, Flyway schema, guardrailed AI agent & Testcontainers
├── dashboard/              # React / TypeScript / Vite console & hardened Nginx HTTP/1.1 proxy
├── infra/                  # Azure Bicep IaC, PowerShell/Bash deploy scripts & 220-device load test script
├── docs/                   # Architecture diagram, Windows/router notes & 49-entry decision log
├── .github/workflows/      # Manual CI workflows (Gitleaks & full build/test via workflow_dispatch)
├── docker-compose.yml      # One-command local PostgreSQL, platform, dashboard & demo-agent stack
├── .gitleaks.toml          # Full-history secret scan rules
└── .env.example            # Safe local configuration template
```

## Recording a Public Demo Walkthrough

Confirm the amber **Demo Mode** badge is visible in the top bar before capturing any screenshots or video:

1. Open the live Azure Demo URL (or start fresh locally with `docker compose down -v && docker compose up --build -d`).
2. Sign in as `admin` / `admin-local-dev` and show the 25 synthetic devices, risk distribution and live SSE indicator.
3. Click `Front-Door-Camera.local`, highlight the "Untrusted device text" banner warning and click **Investigate with AI** to generate CVE findings, a pending isolation proposal and the tool trace.
4. Switch to **Actions**, click **Approve & Execute** to isolate the device, show its status change to `isolated` and click **One-Click Undo** to restore it cleanly.
