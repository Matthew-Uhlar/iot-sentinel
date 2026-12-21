# Platform Services (`platform/`)

*Status: Phase 3 implemented and verified with JUnit 5, Mockito and PostgreSQL 16 Testcontainers tests. Azure Service Bus ingestion (Phase 5), AI investigation service (Phase 6) and approval-gated isolation (Phase 7) are planned next.*

## Language and frameworks used (and why)

- **Java 21 and Spring Boot 3.3.5 (Maven):** Provides strong typing, Java 21 `record` DTOs, layered `controller` / `service` / `repository` architecture and production-ready security and observability.
- **PostgreSQL 16 and Flyway (`V1__initial_schema.sql`):** Versioned migrations create all eight core tables (`device`, `scan`, `observation`, `finding`, `alert`, `action`, `agent_run` and `audit_log`) with `JSONB` columns for scan metadata and evidence. Hibernate runs in `ddl-auto: validate` mode so entity mappings never drift from SQL migrations.
- **Spring Security and `jjwt` 0.12.6:** Stateless HS256 JWT authentication with `ADMIN` and `VIEWER` roles for the dashboard plus constant-time `X-Agent-Token` authentication (`AgentTokenFilter`) for `POST /api/scans`.
- **Platform `SubnetGuardService`:** Independently enforces RFC 1918 private CIDR rules and `ALLOWED_SUBNET` on every incoming scan report and device IP so both the agent and platform enforce the scope boundary.
- **Springdoc OpenAPI (`swagger-ui`):** Interactive API explorer at `http://localhost:8080/swagger-ui.html`.
- **Server-Sent Events (`LiveEventService`):** Streams `scan_ingested` and `alert_acknowledged` updates over `/api/events/stream` to connected React dashboards.
- **JUnit 5, Mockito and Testcontainers (`postgres:16-alpine`):** Tests unit logic, Flyway migrations, idempotent scan ingestion, subnet rejection, RBAC authorization and audit logging against a real PostgreSQL 16 container.

## Running tests locally

```bash
cd platform
mvn test
```
