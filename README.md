# IoT Sentinel

*Agentless home network visibility, guardrailed AI vulnerability triage, and approval-gated IoT isolation.*

IoT Sentinel discovers and fingerprints devices on a home LAN without installing software on smart-home hardware, scores deterministic exposure risks in Java and Spring Boot, investigates high-risk devices with a read-only tool-calling AI agent backed by NIST NVD CVE lookups, and isolates flagged devices only after explicit admin approval with one-click undo.

- **Live Public Azure Demo (Synthetic Data Only):** [Open Demo Dashboard](https://ca-iotsentinel-demo-dashboard.victoriousground-8dc2fc1f.westus3.azurecontainerapps.io)
  - Demo accounts: `admin` / `admin-local-dev` (full review, AI investigation, approve, and undo) or `viewer` / `viewer-local-dev` (read-only)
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

## Components

- **`agent/` (Python 3):** Subnet-locked LAN scanner (ARP, passive mDNS, single-packet SSDP, rate-limited TCP banner checks), offline IEEE OUI vendor lookup with randomized-MAC detection, 11-category fingerprinting, deterministic risk rules, 25-device Demo Mode generator, Service Bus publisher/consumer, and pluggable enforcement adapters (`simulated`, `pihole`, `alert_only`).
- **`platform/` (Java 21 / Spring Boot 3):** REST API, PostgreSQL 16 with Flyway migrations and JSONB columns, Spring Security (local HS256 JWT or Microsoft Entra ID OAuth2), sliding-window rate limits, guardrailed AI triage agent (`mock`, Anthropic Claude, Azure OpenAI) + cached NIST NVD CVE 2.0 lookups, and human-in-the-loop Approve / Reject / Undo workflow.
- **`dashboard/` (React / TypeScript / Vite):** Operations console served behind Nginx (HTTP/1.1 upstream proxy + CSP/security headers) with live SSE updates and polling fallback.
- **`infra/` (Azure Bicep):** Declarative provisioning for Container Apps (Consumption Workload Profiles), Service Bus, Key Vault with Managed Identity RBAC, optional Managed PostgreSQL vs. sidecar toggle, and monthly budget alerts.

## Safety Controls

1. **Strict private subnet lock:** Both [`SubnetGuard`](agent/iot_sentinel_agent/subnet_guard.py) (Python) and [`SubnetGuardService`](platform/src/main/java/com/matthewuhlar/iotsentinel/security/SubnetGuardService.java) (Java) reject public IPs, loopback, link-local, overly broad CIDRs, and any address outside `ALLOWED_SUBNET`.
2. **Read-only discovery:** No exploits, no credential guessing, and no SSDP `LOCATION` auto-fetches. TCP checks are rate-limited by default.
3. **Human approval for any network change:** The AI agent has no execution tool and can only propose a pending action. Only `ROLE_ADMIN` can approve, reject, or undo; `VIEWER` and `X-Agent-Token` receive `403 Forbidden`.
4. **Prompt-injection boundaries:** Device-supplied hostnames, banners, and HTTP titles are sanitized, truncated, wrapped in `[UNTRUSTED_DEVICE_DATA]` delimiters in LLM prompts, and rendered as plain text inside labeled UI containers.
5. **Secrets & abuse controls:** Secrets stay in git-ignored `.env` files locally and Azure Key Vault in the cloud. Per-IP sliding-window rate limits guard `/api/auth/login`, `/api/scans`, and `/api/agent/**`, and the AI agent enforces per-run and daily token caps.

## Quickstart (Local Demo Mode)

Runs the full stack with 25 synthetic devices (never touches your real LAN):

```bash
git clone https://github.com/Matthew-Uhlar/iot-sentinel.git
cd iot-sentinel
docker compose up --build
```

Open `http://localhost:3000` and sign in with `admin` / `admin-local-dev` (or `viewer` / `viewer-local-dev`):

1. Inspect the 25 synthetic devices, deterministic findings, and overnight-arrival alerts.
2. Select `Front-Door-Camera.local` and click **Investigate with AI** to inspect the CVE lookup and tool trace.
3. Open **Actions**, click **Approve & Execute** to isolate the simulated device, and test **One-Click Undo**.
4. OpenAPI docs are available at `http://localhost:8080/swagger-ui.html`.
5. Stop and remove demo containers/volumes with `docker compose down -v`.

### Running Against a Private Home Network

1. Copy `.env.example` to `.env`, set `ALLOWED_SUBNET` to your home CIDR, and replace all local dev passwords and tokens.
2. Start only the core services without `demo-agent`:
   ```bash
   docker compose up --build -d postgres platform dashboard
   ```
3. Run the Python home agent inside your LAN with `--real --upload` (see [agent/README.md](agent/README.md)).
4. For Azure cloud deployment (`demo` or `private` with Entra ID MFA), see [infra/README.md](infra/README.md).

## Testing & Benchmarks

- **Java / Spring Boot:** `cd platform && mvn test` — 28 tests covering unit logic, RBAC, guardrails, an 18-device AI evaluation suite (`AgentEvaluationTest`), and a 220-device scan ingestion benchmark (`IngestionLoadTest`) against PostgreSQL 16 via Testcontainers.
- **Python agent:** `cd agent && pytest` — 67 offline unit tests covering `SubnetGuard`, OUI/fingerprinting, risk rules, Demo Mode, Service Bus publishing, and enforcers.
- **Standalone HTTP load test:** `python3 infra/scripts/load-test-200.py` (220-device scan ingestion, idempotent duplicate replay, and paginated queries).
- **Secret scanning:** Full-history scan configured with `.gitleaks.toml`.

## Engineering Notes & Trade-offs

Detailed architecture decisions live in [docs/decisions.md](docs/decisions.md). A few real-world constraints encountered while deploying:

- **Azure for Students constraints:** Deploying in `westus3` hit PostgreSQL Flexible Server SKU restrictions, Container Apps Express-mode defaults (which block Key Vault secret references and sidecars), and disabled ACR Tasks. Solved with a `useManagedPostgres` Bicep toggle (defaulting to an in-pod PostgreSQL 16 sidecar for the student demo), explicit `WorkloadProfiles` Consumption mode, and local `--platform linux/amd64` Docker builds pushed via `az acr login`.
- **Nginx HTTP/1.1 & CORS alignment:** Container Apps' Envoy ingress rejects Nginx's default HTTP/1.0 proxy requests (`426 Upgrade Required`), and forwarding the browser `Origin` header after rewriting `Host` triggers Spring Security CORS rejections. Setting `proxy_http_version 1.1` and clearing `Origin` on the internal `/api/` proxy fixed both.
- **ISP-managed consumer routers:** Many home routers expose no local LAN control API. Rather than faking router integration, isolation sits behind a pluggable `DeviceEnforcer` interface (`AlertOnlyEnforcer`, `PiholeEnforcer` for Pi-hole v6 DNS groups, and `SimulatedEnforcer`).
- **Randomized MAC addresses:** Modern phones and laptops set the IEEE locally administered bit (`0x02`), making OUI lookups unreliable. The classifier detects randomized MACs explicitly and falls back to mDNS, SSDP, and reverse DNS signals.

## Repository Layout

```text
iot-sentinel/
├── agent/                  # Python 3 LAN scanner, OUI/risk engine, Demo Mode, Service Bus & enforcers
├── platform/               # Java 21 / Spring Boot 3 API, Flyway schema, AI agent & Testcontainers tests
├── dashboard/              # React / TypeScript / Vite UI & Nginx reverse proxy
├── infra/                  # Azure Bicep IaC, deploy scripts & 220-device load test script
├── docs/                   # Architecture notes, environment setup & decision log
├── .github/workflows/      # Manual CI workflows (Gitleaks & build/test via workflow_dispatch)
├── docker-compose.yml      # Local PostgreSQL, platform, dashboard & demo-agent stack
├── .gitleaks.toml          # Secret scan rules
└── .env.example            # Local configuration template
```
