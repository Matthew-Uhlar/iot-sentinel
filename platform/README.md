# Platform Services (`platform/`)

Java 21 / Spring Boot 3 backend API handling scan ingestion, deterministic risk persistence, guardrailed AI vulnerability investigations, and approval-gated isolation workflows.

## Language and frameworks used (and why)

- **Java 21 and Spring Boot 3.3.5 (Maven):** Provides strong typing, Java 21 `record` DTOs, layered `controller` / `service` / `repository` architecture and production-ready security and observability.
- **PostgreSQL 16 and Flyway (`V1__initial_schema.sql`):** Versioned migrations create all eight core tables (`device`, `scan`, `observation`, `finding`, `alert`, `action`, `agent_run` and `audit_log`) with `JSONB` columns for scan metadata, evidence and AI trace logs. Hibernate runs in `ddl-auto: validate` mode so entity mappings never drift from SQL migrations.
- **Spring Security, `jjwt` 0.12.6 and OAuth2 Resource Server:** Supports stateless HS256 JWT (`ADMIN` and `VIEWER` roles) locally and Microsoft Entra ID OAuth2 (`AUTH_MODE=entra`) in Azure, plus constant-time `X-Agent-Token` authentication (`AgentTokenFilter`) for `POST /api/scans`.
- **Azure Service Bus (`azure-messaging-servicebus` + `azure-identity`):** Consumes `scan-reports` over AMQP-over-WebSockets (port 443) via Managed Identity with manual settlement, idempotent deduplication and dead-lettering for invalid or out-of-subnet messages.
- **Guardrailed AI Investigation Agent (`ai/`):**
  - Provider-agnostic `LlmClient` interface supporting `mock` (offline deterministic tool-using agent), `anthropic` (Claude Messages API) and `azure-openai`.
  - Eight allow-listed read-only and proposal-only tools (`AgentToolExecutor`): `list_devices`, `get_device`, `get_scan_history`, `lookup_cves` (cached/rate-limited `NvdCveClient`), `request_safe_check` (subnet-locked), `get_vendor_advisory` (allow-listed URLs only), `submit_finding` (strict schema validation with retry-once -> `needs_review`) and `propose_action` (pending approval only).
  - Prompt-injection defense wrapping all device-supplied strings in `[UNTRUSTED_DEVICE_DATA]` envelopes, daily/per-run token budgets and full trace persistence in `agent_run`.
- **JUnit 5, Mockito and Testcontainers (`postgres:16-alpine`):** Covers unit tests, full PostgreSQL 16 integration tests, guardrail checks, the 18-device AI evaluation suite (`AgentEvaluationTest`), and the 220-device ingestion benchmark (`IngestionLoadTest`).

## Running tests locally

```bash
cd platform
mvn test
```
