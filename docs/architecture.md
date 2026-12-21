# Architecture and Design Decisions

*Status: Complete (Phases 0 through 8 implemented and verified). See [decisions.md](decisions.md) for the full 49-entry Architecture Decision Record log.*

## Two-half split (home agent and cloud platform)

A cloud platform cannot directly reach devices behind a home router without opening inbound ports or running a VPN. IoT Sentinel splits responsibilities into two halves:

1. **Local home agent (`agent/`):** Runs inside the home LAN, performs gentle discovery and fingerprinting, sends scan reports outbound over HTTPS or AMQP-over-WebSockets (TCP 443) and listens for human-approved commands.
2. **Cloud platform (`platform/` and `dashboard/`):** Ingests scan reports idempotently, tracks device history in PostgreSQL 16, runs deterministic risk rules, investigates high-risk or new devices with a guardrailed AI agent and serves approval and one-click undo controls in a React dashboard.

```mermaid
flowchart LR
    subgraph HomeLAN["Home Network (Private RFC 1918 Subnet)"]
        Devices["Smart Home Devices<br/>(Cameras, TVs, Plugs, Router)"]
        Agent["Python Home Agent<br/>(ARP, mDNS, SSDP, Gentle TCP,<br/>OUI & Risk Rules)"]
        Enforcers["Pluggable Enforcers<br/>(Simulated, Pi-hole, Alert-Only)"]
        Devices -->|"Read-only LAN discovery"| Agent
        Enforcers -->|"Approved & reversible only"| Devices
    end

    subgraph AzureCloud["Azure Cloud (Workload Profiles Consumption)"]
        SBScan["Azure Service Bus<br/>scan-reports queue"]
        SBCmd["Azure Service Bus<br/>commands queue"]
        KV["Azure Key Vault<br/>(Managed Identity RBAC)"]
        Platform["Java 21 / Spring Boot 3 Platform<br/>(REST API, Rate Limits, RBAC,<br/>AI Investigation Agent)"]
        DB[("PostgreSQL 16<br/>(Flyway + JSONB)")]
        NVD["NIST NVD CVE 2.0 API<br/>(Cached & Rate-Limited)"]
        Dash["React / TypeScript Dashboard<br/>(Nginx HTTP/1.1 + Security Headers)"]

        Agent -->|"Outbound AMQP/WS 443<br/>(Send-only SAS)"| SBScan
        SBScan -->|"Managed Identity"| Platform
        KV -.->|"Secret references"| Platform
        Platform <--> DB
        Platform <-->|"Read-only lookup"| NVD
        Dash <-->|"Internal HTTPS + SSE"| Platform
        Platform -->|"Human-approved only"| SBCmd
        SBCmd -->|"Outbound AMQP/WS 443<br/>(Listen-only SAS)"| Enforcers
    end
```

Why this split matters: outbound-only communication avoids exposing home router ports to the internet while mirroring how enterprise agentless network visibility platforms operate.

## Implemented tech stack

| Component | Location | Technology | Why |
| --- | --- | --- | --- |
| Home agent | Windows PC or Linux/Pi on home LAN | Python 3 (`scapy`, `zeroconf`, `netaddr`, `pydantic`, `azure-servicebus`) | Strong packet/mDNS libraries, offline IEEE OUI lookup and strict Pydantic validation |
| Platform API & consumer | Azure Container Apps (internal) | Java 21, Spring Boot 3.3, Spring Security, Spring Data JPA, Azure Service Bus SDK | Layered REST API, constant-time agent token auth, RBAC, sliding-window rate limits and manual queue settlement |
| AI investigation agent | Inside Spring Boot platform | Pluggable `LlmClient` (`mock`, Anthropic Claude, Azure OpenAI) + `NvdCveClient` | Zero-lock-in tool calling with 8 allow-listed tools, untrusted data quoting, schema validation and token budgets |
| Database | In-pod PostgreSQL 16 sidecar (demo) or Azure PostgreSQL Flexible Server (prod toggle) | PostgreSQL 16 + Flyway (`V1__initial_schema.sql`) | Relational device history plus JSONB columns for flexible scan observations, AI traces and audit logs |
| Dashboard | Azure Container Apps (external HTTPS) | React, TypeScript, Vite, Nginx 1.27 | Fast typed UI with SSE live updates, lazy-loaded MSAL Entra PKCE auth and hardened browser security headers |
| Messaging | Azure Service Bus Basic | `scan-reports` and `commands` queues | Decouples home agent from cloud uptime, dead-letters unsafe messages and uses least-privilege SAS policies |
| Secrets and auth | Azure Key Vault and Local JWT / Microsoft Entra ID | User-Assigned Managed Identity, Key Vault secret references and OAuth2 / OIDC | Zero plaintext secrets in container configuration with dual local/Entra auth support |
| Infrastructure as Code | `infra/bicep/` | Azure Bicep (`main.bicep`) + PowerShell & Bash deploy scripts | Repeatable `demo` and `private` environments with a built-in \$10/month Azure Budget alert |

## Relational + JSONB data model

- `device`: One row per discovered device (`id`, `mac`, `ip`, `hostname`, `vendor`, `mac_randomized`, `device_type`, `type_confidence`, `first_seen`, `last_seen`, `risk_score`, `risk_level`, `status`). Synthetic deterministic MACs are used in demo mode.
- `scan`: Metadata for each scan run (`id`, `external_scan_id` unique for idempotency, `started_at`, `finished_at`, `device_count`, `source_agent`, `allowed_subnet`, `demo_mode`).
- `observation`: Per-scan snapshot for a device (`open_ports`, `services`, `banners` stored as JSONB).
- `finding`: Risk findings created by deterministic rules or the AI agent (`rule_id`, `type`, `severity`, `points`, `cve_id`, `evidence`, `recommendation`, `created_by`, `status`).
- `alert`: Notifications for newly appeared devices and risk score jumps with acknowledgment tracking.
- `action`: Human-approved commands (`isolate`, `block`, `monitor`) with requester, approver, lifecycle status (`pending`, `completed`, `dispatched`, `reverted`, `rejected`) and structured execution result JSONB.
- `agent_run`: Full AI investigation trace (`steps`, `tool_calls` JSONB, `tokens`, `outcome`).
- `audit_log`: Append-only record of every scan upload, status edit, AI run, action approval, rejection and undo.

## Deterministic scanning vs AI judgment

Facts come from deterministic code: ARP sweeps, mDNS/SSDP listeners, OUI lookups, gentle TCP port checks and rule-based scoring. The AI agent focuses strictly on interpretation: correlating banners and firmware versions against NVD CVEs, requesting allow-listed safe checks, writing plain-English explanations and proposing reversible actions that require explicit human admin approval.
