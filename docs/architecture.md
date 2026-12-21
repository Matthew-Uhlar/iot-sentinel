# Architecture and Design Decisions

*Status: Planned architecture as of Phase 0. Individual components will be marked active as each phase is completed.*

## Two-half split (home agent and cloud platform)

A cloud platform cannot directly reach devices behind a home router without opening inbound ports or running a VPN. IoT Sentinel splits responsibilities into two parts:

1. **Local home agent (`agent/`):** Runs inside the home LAN, performs gentle discovery and fingerprinting, sends scan reports outbound over HTTPS and polls for approved commands.
2. **Cloud platform (`platform/` and `dashboard/`):** Ingests scan reports, tracks device history in PostgreSQL, runs deterministic risk rules, investigates high-risk or new devices with an AI agent and presents findings and approval controls in a web dashboard.

Why this split matters: outbound-only communication avoids exposing home router ports to the internet while mirroring how enterprise agentless network visibility platforms operate.

## Planned tech stack

| Component | Location | Technology | Why |
| --- | --- | --- | --- |
| Home agent | Windows PC at home | Python (`scapy`, `zeroconf`, `requests`) | Strong network discovery libraries and easy local deployment |
| Ingestion service | Azure Container Apps | Java 21, Spring Boot 3, Spring Cloud Azure Service Bus | Reliable queue consumption with dead-lettering and idempotent processing |
| API service | Azure Container Apps | Spring Boot 3, Spring Security, Spring Data JPA | Clean layered REST API with role-based access control |
| AI agent service | Azure Container Apps | Spring Boot with pluggable AI provider interface (Anthropic Claude / Azure OpenAI) | Keeps model choice behind an interface with schema validation and token budgets |
| Database | Azure Database for PostgreSQL | PostgreSQL 16 with Flyway migrations | Relational history plus JSONB columns for flexible scan observations |
| Dashboard | Azure Container Apps (nginx) | React, TypeScript and Vite | Fast typed UI with live updates |
| Messaging | Azure Service Bus | `scan-reports` and `commands` queues | Decouples home agent from cloud uptime and supports dead-letter handling |
| Secrets and auth | Azure Key Vault and Microsoft Entra ID | Managed identity and OAuth2 / OIDC with MFA | Eliminates static secrets in config and uses enterprise authentication |
| Vulnerability data | External API | NVD CVE API (cached and rate-limited) | Public authoritative CVE records by vendor, product and version |

## Planned data model

- `device`: One row per discovered device (`id`, `mac`, `ip`, `hostname`, `vendor`, `device_type`, `os_guess`, `first_seen`, `last_seen`, `risk_score`, `status`). MAC addresses are hashed in demo mode.
- `scan`: Metadata for each scan run (`id`, `started_at`, `finished_at`, `device_count`, `source_agent`).
- `observation`: Per-scan snapshot for a device (`open_ports`, `services`, `banners` stored as JSONB).
- `finding`: Risk findings created by deterministic rules or the AI agent (`type`, `severity`, `cve_id`, `evidence`, `recommendation`, `created_by`, `status`).
- `alert`: Notifications for new devices or risk score changes.
- `action`: Human-approved commands (`isolate`, `block`, `allow`) with requester, approver, status and result.
- `agent_run`: Full AI investigation trace (`steps`, `tool_calls`, `tokens`, `outcome`).
- `audit_log`: Append-only record of who did what and when.

## Deterministic scanning vs AI judgment

Facts come from deterministic code: ARP sweeps, mDNS/SSDP listeners, OUI lookups, port checks and rule-based scoring. The AI agent (Phase 6) focuses on interpretation: correlating banners and firmware versions against NVD CVEs, requesting allow-listed safe checks and writing plain-English explanations and recommendations.
