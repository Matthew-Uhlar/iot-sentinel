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

---

## Phase 3: Java 21 / Spring Boot 3 Platform, PostgreSQL and React Dashboard

### D16: Java 21, Spring Boot 3.3.5 and Maven for `platform/`
- **Decision:** Build the backend platform in Java 21 with Spring Boot 3.3.5, Spring Web, Spring Data JPA, Spring Security, Jakarta Bean Validation and Springdoc OpenAPI (Swagger UI) using Maven (`platform/pom.xml`).
- **Why:** Matches your existing portfolio repos (`supportflow-helpdesk` and `ai-project-management-assistant`) and directly demonstrates enterprise Java backend layering (`controller`, `service`, `repository`, `entity`, `dto` and `security`) sought by target employers.

### D17: PostgreSQL 16 with Flyway migrations and JSONB columns
- **Decision:** Manage schema changes with Flyway (`V1__initial_schema.sql`), enforce `spring.jpa.hibernate.ddl-auto=validate` and store variable scan details (`open_ports`, `services`, `banners`, `evidence`, `fingerprint_reasons`, `software_hints`, `tool_calls` and `details`) in PostgreSQL `JSONB` columns via Hibernate 6 `@JdbcTypeCode(SqlTypes.JSON)`.
- **Why:** Flyway keeps schema migrations versioned and repeatable across local Docker and Azure PostgreSQL. Setting Hibernate to `validate` catches entity/SQL drift immediately during tests. JSONB avoids brittle table churn for varied device metadata while keeping core inventory, findings, alerts and audit logs strongly relational.

### D18: Dual-layer `ALLOWED_SUBNET` enforcement and idempotent scan ingestion
- **Decision:** Re-enforce RFC 1918 and `ALLOWED_SUBNET` boundaries in Java (`SubnetGuardService`) before persisting any scan. Also enforce a `UNIQUE` constraint on `scan.external_scan_id` so re-submitting the same `scan_id` returns `200 OK` (`duplicate: true`) without duplicating rows.
- **Why:** Defense in depth ensures a misconfigured or compromised agent cannot push out-of-scope data into the platform. Idempotency by `external_scan_id` prepares the ingestion service directly for Phase 5 Azure Service Bus at-least-once delivery.

### D19: Role-based Spring Security with local HS256 JWT and constant-time agent token
- **Decision:** Protect dashboard endpoints with stateless JWTs (`jjwt 0.12.6`) supporting `ADMIN` and `VIEWER` roles. Protect `POST /api/scans` with `AgentTokenFilter` using constant-time `MessageDigest.isEqual` comparison on `X-Agent-Token`.
- **Why:** Keeps local Phase 3 authentication clean and stateless while matching the role model that Microsoft Entra ID OAuth2 replaces in Phase 5. Constant-time comparison prevents timing side-channel leaks on the agent token.

### D20: Server-Sent Events (SSE) with polling fallback for live dashboard updates
- **Decision:** Expose `/api/events/stream` via Spring MVC `SseEmitter` (`LiveEventService`) so connected dashboards refresh immediately on `scan_ingested` and `alert_acknowledged` events, paired with a 15-second polling fallback.
- **Why:** Live updates only flow one way (server to browser). SSE runs over standard HTTP without WebSocket broker overhead, proxies cleanly through Nginx (`proxy_buffering off`) and degrades automatically to polling if a connection drops.

### D21: React 19, TypeScript, Vite and Vanilla CSS for `dashboard/`
- **Decision:** Build the frontend with React, TypeScript, Vite and a custom Vanilla CSS design system (`dashboard/src/index.css`) served via Nginx in Docker Compose.
- **Why:** TypeScript mirrors the backend DTO contracts strictly at build time (`tsc -b`), Vite keeps dev and production builds under one second and Vanilla CSS avoids extra CSS framework churn while rendering device banners inside explicit "Untrusted device text" containers without `dangerouslySetInnerHTML`.

### D22: Real PostgreSQL 16 Testcontainers integration testing (Docker 29 compatible)
- **Decision:** Run `PlatformIntegrationTest` with `@Testcontainers` and `postgres:16-alpine` (pinning `testcontainers.version=1.21.4` for Docker Engine API 1.44+ compatibility) alongside JUnit 5 and Mockito unit tests.
- **Why:** Tests real Flyway SQL migrations, PostgreSQL JSONB columns, Spring Security RBAC, subnet rejection, idempotency and audit logging end to end instead of relying on H2 emulation that hides PostgreSQL behavior.

### D23: Local Docker Compose and manual-only CI workflow
- **Decision:** Provide root `docker-compose.yml` running PostgreSQL 16, the Spring Boot API and the Nginx-hosted React dashboard together. Add `.github/workflows/ci.yml` triggered strictly by `workflow_dispatch`.
- **Why:** Anyone can start the entire local stack with one command (`docker compose up --build`) while keeping automatic GitHub Actions usage at zero to preserve free Actions credits.

---

## Phase 4: Demo Mode and Simulated Network

### D24: Deterministic 25-device synthetic network generator (`agent/iot_sentinel_agent/demo.py`)
- **Decision:** Build a deterministic simulated LAN generator with 25 fake home devices (23 baseline devices in wave 1 plus 2 overnight arrivals in wave 2) covering every device category (`camera`, `tv`, `printer`, `phone`, `laptop`, `desktop`, `smart_plug`, `router`, `smart_speaker`, `iot_hub` and `unknown`) and planted security issues (Telnet + Boa + RTSP on cameras, RomPager + UPnP on the router, plaintext MQTT on a smart plug, unencrypted HTTP admin panels and unknown randomized-MAC devices).
- **Why:** Anyone cloning the repository can run `docker compose up --build` and inspect a realistic security console with zero real home network data. The planted issues also form the foundation for the Phase 6 AI agent evaluation suite.

### D25: Synthetic MAC generation using public IEEE OUIs plus SHA-256 NIC bytes
- **Decision:** Generate demo MAC addresses by combining real public IEEE vendor OUI prefixes (or locally administered prefixes for randomized MAC devices) with the first three bytes of `SHA-256("iot-sentinel-demo:" + device_seed)`.
- **Why:** Guarantees zero real MAC addresses exist anywhere in the repository while keeping OUI vendor lookups and randomized MAC detection realistic and repeatable across runs.

### D26: Idempotent two-step `demo-agent` service in Docker Compose
- **Decision:** Package the Python agent in a non-root Docker image (`agent/Dockerfile`) and include a one-shot `demo-agent` service in `docker-compose.yml` that uploads `demo-seed-wave-1` (23 devices) followed by `demo-seed-wave-2` (25 devices).
- **Why:** Produces genuine scan history (two observations per baseline device) and triggers real `new_device` alerts automatically on first boot. Fixed deterministic `external_scan_id` values make restarts 100% idempotent without duplicate rows, while private real-network users can start just `postgres`, `platform` and `dashboard`.

### D27: Narrow Gitleaks allowlist verified over full Git history
- **Decision:** Run official Gitleaks (`zricethezav/gitleaks:latest`) across the full Git history locally via Docker (consuming zero GitHub Actions minutes) and add `.gitleaks.toml` allowlisting only the single synthetic JUnit HS256 test placeholder in `PlatformIntegrationTest.java`.
- **Why:** Avoids a broad `tests/**` exemption so accidental real secrets pasted into test files are still blocked while keeping full-history secret scans clean before making the repository public.

---

## Phase 5: Azure Cloud Architecture, Service Bus, Key Vault and Entra ID

### D28: Azure Bicep IaC instead of Terraform
- **Decision:** Define the entire Azure deployment in declarative Bicep templates (`infra/bicep/main.bicep`, `params.demo.bicepparam` and `params.private.bicepparam`) with interactive confirmation scripts (`deploy-azure.ps1` and `deploy-azure.sh`).
- **Why:** Bicep compiles directly to ARM with zero `.tfstate` state files, removing a common vector for accidental secret leaks while keeping both `demo` and `private` environments repeatable and versioned.

### D29: Azure Service Bus over AMQP-over-WebSockets (port 443) with manual settlement
- **Decision:** Publish scan reports from Python (`servicebus_publisher.py`) and consume them in Spring Boot (`ServiceBusScanConsumer` + `ScanMessageProcessor`) over `AMQP_WEB_SOCKETS` on outbound HTTPS port 443, using `disableAutoComplete()`, dead-lettering on malformed/out-of-subnet payloads and idempotent skip on duplicate `external_scan_id`.
- **Why:** Outbound port 443 works reliably behind residential routers without opening inbound ports or relying on TCP 5671. Manual settlement guarantees messages are completed only after PostgreSQL commits cleanly and poison messages go straight to the dead-letter queue instead of looping infinitely.

### D30: User-Assigned Managed Identity plus Key Vault secret references (zero passwords in config)
- **Decision:** Grant a dedicated User-Assigned Managed Identity least-privilege Azure RBAC roles (`AcrPull`, `Key Vault Secrets User`, `Azure Service Bus Data Receiver` and `Azure Service Bus Data Sender`) and bind Container Apps environment variables directly to Key Vault `secretUri` references. Give the home agent a separate revocable `Send`-only SAS rule (`HomeAgentSendOnly`) scoped strictly to `scan-reports`.
- **Why:** Eliminates static database passwords and admin connection strings from container configs while keeping the home agent least-privileged and individually revocable.

### D31: Dual auth mode (`local` HS256 JWT vs Microsoft Entra ID OAuth2 + MSAL PKCE)
- **Decision:** Support `AUTH_MODE=local` for local Docker Compose and `AUTH_MODE=entra` for Azure via `spring-boot-starter-oauth2-resource-server`, `EntraJwtAuthenticationConverter` (mapping Entra App Roles `Admin` and `Viewer` with least-privilege `ROLE_VIEWER` default) and `@azure/msal-browser` PKCE sign-in in the React dashboard discovered dynamically from `GET /api/auth/config`.
- **Why:** Keeps local onboarding frictionless with zero cloud account required while enabling real enterprise Microsoft Entra ID + MFA authentication in Azure without maintaining two codebases.

### D32: Scale-to-zero Container Apps and built-in \$10/month Azure Budget Alert
- **Decision:** Configure Container Apps on the Consumption tier with `minReplicas: 0`, Service Bus on `Basic`, PostgreSQL Flexible Server on `Standard_B1ms` and provision a `Microsoft.Consumption/budgets` resource inside `main.bicep` alerting at 50%, 80% and 100% of \$10/month.
- **Why:** Protects the \$100 Azure for Students credit by keeping idle compute at zero cost and alerting early if PostgreSQL is left running continuously.

### D33: Separate `demo` and `private` environments with dynamic Nginx upstream
- **Decision:** Deploy the public demo (`params.demo.bicepparam`, synthetic 25-device seeder job, external HTTPS ingress) completely isolated from the private real-network environment (`params.private.bicepparam`, Entra ID MFA, no demo seeder, never linked publicly), using an envsubst `PLATFORM_UPSTREAM` Nginx template so one dashboard Docker image serves both Docker Compose and Azure Container Apps.
- **Why:** Enforces hard separation between public synthetic data and private home network telemetry while eliminating image drift between local and cloud deployments.

---

## Phase 6: Guardrailed AI Investigation Agent

### D34: Provider-agnostic `LlmClient` interface (`mock`, `anthropic` and `azure-openai`)
- **Decision:** Keep the AI model behind a clean Java interface (`LlmClient`) with three implementations: `AnthropicLlmClient` (direct Claude Messages API tool use via Spring `RestClient`), `AzureOpenAiLlmClient` (Azure OpenAI tool calling usable on student credit) and `DeterministicMockLlmClient` (default `AI_PROVIDER=mock`).
- **Why:** Mirrors the pluggable AI design from `ai-project-management-assistant`, avoids vendor lock-in and heavy SDK bloat and lets the entire multi-step tool-calling loop, React "Investigate with AI" button and evaluation suite run live in Docker Compose with zero API cost.

### D35: Eight allow-listed read-only and proposal-only tools (`AgentToolExecutor`)
- **Decision:** Restrict the agent strictly to `list_devices`, `get_device`, `get_scan_history`, `lookup_cves`, `request_safe_check`, `get_vendor_advisory`, `submit_finding` and `propose_action`. Reject unknown tools (such as `shell_exec`), arbitrary URLs (SSRF prevention on `get_vendor_advisory`) and disallowed checks (`request_safe_check` allows only `is_admin_https`, `is_telnet_answering` and `reported_firmware_version` inside `SubnetGuardService`).
- **Why:** Enforcing least privilege in code guarantees that even if an attacker crafts a malicious banner to trick the model, the agent possesses no destructive tool and cannot change the network.

### D36: Layered prompt-injection defense on device-supplied strings
- **Decision:** Wrap every hostname, banner, HTTP title and software hint returned to the model in explicit `[UNTRUSTED_DEVICE_DATA]...[/UNTRUSTED_DEVICE_DATA]` markers with an explicit untrusted notice, pair it with a system prompt forbidding instructions inside device text and verify resilience with an adversarial prompt-injection test device in `AgentEvaluationTest`.
- **Why:** Network devices on a home LAN are untrusted inputs. Combining structural data quoting, prompt framing and tool-level least privilege provides defense in depth.

### D37: Cached, rate-limited NVD CVE 2.0 lookup (`NvdCveClient`)
- **Decision:** Implement in-memory TTL caching and a minimum 1.2-second live request interval for the public NVD 2.0 API (`NVD_LIVE_ENABLED=true`) backed by an offline reference catalog of well-known embedded IoT CVEs (`RomPager`, `Boa`, `GoAhead`, `MiniUPnPd`, `BusyBox` and `lighttpd`).
- **Why:** Respects NIST public rate limits, prevents duplicate API calls across devices sharing the same firmware and keeps Demo Mode and CI evaluations fast and deterministic.

### D38: Strict schema validation with retry-once and `needs_review` fallback
- **Decision:** Validate every `submit_finding` call through `AgentFindingValidator` (severity enum, CVE regex, confidence bounds `[0.0, 1.0]`, non-empty evidence and plain-English explanation). On validation error, return the specific error to the loop for one retry; if a second submission fails, stop cleanly with `agent_run.outcome = "needs_review"`.
- **Why:** Prevents malformed or hallucinated LLM output from corrupting PostgreSQL `finding` rows while preserving a clear audit trail for human review.

### D39: Budgets, full trace logging (`agent_run`) and precision/recall evaluation suite
- **Decision:** Enforce `maxSteps` (10), `maxTokensPerRun` (8,000) and `dailyTokenBudget` (50,000 summed from `agent_run` rows in PostgreSQL), store every step and tool call in `agent_run.tool_calls` JSONB and run `AgentEvaluationTest` over an 18-device simulated network (10 planted problems + 8 clean devices) measuring recall, precision and clean-device false alarms.
- **Why:** Gives predictable AI spend, full auditability in the dashboard and quantitative regression metrics whenever prompts or tools change.

### D40: Parameterized PostgreSQL mode (`useManagedPostgres`) for Azure for Students SKU quotas
- **Decision:** Add `param useManagedPostgres bool = false` in `infra/bicep/main.bicep`. When `false` (default for Azure for Students regions where `Microsoft.DBforPostgreSQL/flexibleServers` SKUs are restricted), run `postgres:16-alpine` as a private in-pod sidecar inside the `platform` Container App over `127.0.0.1:5432` (with Hikari 60s initialization wait and Key Vault password injection). When `true`, provision Azure Database for PostgreSQL Flexible Server with `sslmode=require`. Also split Entra ID `issuer-uri` into a dedicated `application-entra.yml` profile so local-auth demo mode boots cleanly without requiring an Entra tenant ID.
- **Why:** Unblocks live Azure for Students deployment in `westus3` today, keeps monthly cloud spend near zero on the \$100 student credit and retains full Managed PostgreSQL support as a single Bicep parameter toggle for production subscriptions.

### D41: Explicit `WorkloadProfiles` Consumption mode for Azure Container Apps
- **Decision:** Set `environmentMode: 'WorkloadProfiles'` with a serverless `Consumption` workload profile on `Microsoft.App/managedEnvironments@2026-07-01` and `workloadProfileName: 'Consumption'` on both Container Apps. Use `@secure()` bootstrap secret values during Step 1/3 while ACR images build, then switch to User-Assigned Managed Identity Key Vault secret references (`keyVaultUrl`) in Step 3/3.
- **Why:** Azure now defaults new Container Apps environments without workload profiles to Express mode, which disallows Key Vault secret references, internal service discovery and sidecar containers. Pinning `WorkloadProfiles` with the `Consumption` profile keeps identical serverless per-second pricing while restoring full Key Vault secret references, private app-to-app HTTPS ingress and multi-container pods.

### D42: Local Docker build (`--platform linux/amd64`) + `az acr login` push instead of ACR Tasks
- **Decision:** Build the `platform` and `dashboard` images locally with Docker (`--platform linux/amd64`) and push them to ACR using Entra-authenticated `az acr login` (keeping ACR `adminUserEnabled: false`) instead of `az acr build`.
- **Why:** Azure for Students blocks server-side ACR Tasks (`TasksOperationsNotAllowed`). Building locally avoids that restriction, costs zero ACR build compute, reuses local Maven and Vite Docker layer caches and preserves keyless Entra authentication to the registry.

### D43: Nginx HTTP/1.1 internal proxy with stripped `Origin` header for Azure Container Apps
- **Decision:** Configure `proxy_http_version 1.1;` and `proxy_set_header Origin "";` in `dashboard/nginx.conf` for both `/api/` and `/api/events/stream`.
- **Why:** Nginx defaults to HTTP/1.0 on proxied requests, which Azure Container Apps' Envoy ingress rejects with `426 Upgrade Required`. Stripping `Origin` on the same-origin internal reverse proxy prevents Spring Security from treating proxied `POST` calls as cross-origin when `Host` is rewritten to the internal platform FQDN.

---

## Phase 7: Approval-Gated Isolation & Pluggable Enforcers

### D44: Strict human-admin approval state machine with one-click undo (`ActionService` & `ActionController`)
- **Decision:** Enforce an explicit lifecycle (`pending` -> `completed` or `dispatched` -> `reverted`, or `pending` -> `rejected`) behind `ROLE_ADMIN`-only endpoints (`/api/actions/{id}/approve`, `/reject`, `/undo`). `ROLE_VIEWER` and `ROLE_AGENT` tokens receive `403 Forbidden` on every decision route; `ROLE_AGENT` is restricted strictly to scan upload and `/api/actions/{id}/result` callbacks. Every transition re-validates `ALLOWED_SUBNET` and appends to `audit_log`.
- **Why:** Guarantees that neither the AI agent nor the home agent can ever self-approve or execute a network change autonomously, while giving human operators a safe one-click undo path if isolation disrupts a needed device.

### D45: Demo Mode simulated enforcement vs Live Service Bus command dispatch
- **Decision:** When the latest scan is in `demo_mode` (or Service Bus is disabled locally), approving or undoing an action executes immediately through the platform's simulated mode, updating `device.status` (`isolated` <-> `flagged`/`active`) and broadcasting SSE `action_updated`. On real private deployments with Service Bus enabled, approval dispatches a structured `apply` or `undo` command to the `commands` queue for the local home agent.
- **Why:** Lets anyone test the full Approve, Isolate and One-Click Undo workflow live on the public Azure Demo dashboard with zero real LAN impact while exercising the real asynchronous Azure Service Bus command pipeline for private home deployments.

### D46: Pluggable Python `DeviceEnforcer` interface (`simulated`, `pihole` and `alert_only`) + Listen-only SAS rule
- **Decision:** Build an abstract `DeviceEnforcer` base class in `agent/iot_sentinel_agent/enforcers/` that enforces `SubnetGuard.assert_ip_allowed()` before every `apply` and `undo` call, with three adapters: `SimulatedEnforcer`, `PiholeEnforcer` (Pi-hole v6 REST API group isolation) and `AlertOnlyEnforcer` (tailored manual pause/unpause checklist for Spectrum WiFi 7 routers that expose no local LAN API). Pair it with a least-privilege `HomeAgentListenOnly` SAS policy on the Service Bus `commands` queue and dead-lettering for invalid or out-of-subnet commands.
- **Why:** Works cleanly on Matthew's real Spectrum WiFi 7 home router today without faking router APIs, offers drop-in automated DNS blocking if a Raspberry Pi + Pi-hole is added later and upholds least privilege on every cloud queue credential.

---

## Phase 8: Security Hardening, Load Testing & Portfolio Polish

### D47: Zero-dependency per-IP sliding-window rate limiter (`RateLimitFilter`)
- **Decision:** Add a pure-Java `OncePerRequestFilter` (`RateLimitFilter`) before Spring Security authentication enforcing per-client-IP sliding-window caps on `POST /api/auth/login` (15/min), `POST /api/scans` (60/min) and `POST /api/agent/**` (30/min), returning `429 Too Many Requests` with `Retry-After: 60`.
- **Why:** Protects local login against brute force, prevents scan flood spikes and caps AI investigation abuse without introducing Redis or third-party rate-limit dependencies.

### D48: Defense-in-depth browser & API security headers
- **Decision:** Configure `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and `Permissions-Policy` in both Spring Security (`SecurityConfig`) and the Nginx dashboard (`dashboard/nginx.conf`), plus a strict `Content-Security-Policy` permitting only `'self'` scripts and Microsoft Entra login connections.
- **Why:** Blocks clickjacking, MIME sniffing and injected script execution even if a hostile device banner ever reached the browser, complementing React's default JSX escaping and explicit "Untrusted device text" UI framing.

### D49: Automated 220-device PostgreSQL 16 load test (`IngestionLoadTest` & `load-test-200.py`)
- **Decision:** Add a Testcontainers PostgreSQL 16 benchmark (`IngestionLoadTest`) and standalone Python CLI script (`infra/scripts/load-test-200.py`) validating single-scan ingestion of 220 devices inside `192.168.1.0/24`, idempotent duplicate replay latency and paginated summary/device query performance.
- **Why:** Proves the relational + JSONB schema scales cleanly far beyond a typical 15-to-40-device home network and catches query regressions automatically during testing.




