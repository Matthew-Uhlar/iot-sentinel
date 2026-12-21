package com.matthewuhlar.iotsentinel;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Phase 8 ingestion benchmark verifying PostgreSQL 16 handles a 220-device scan
 * smoothly, stays idempotent on duplicate delivery and serves paginated queries quickly.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
@TestPropertySource(properties = {
        "app.security.allowed-subnet=192.168.1.0/24",
        "app.security.agent-api-token=load-test-agent-token-000",
        "app.security.jwt-secret=loadtest-junit-placeholder-000000000000000",
        "app.security.local-users.admin-username=admin",
        "app.security.local-users.admin-password=admin-test-pass"
})
class IngestionLoadTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine");

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;

    @Test
    void ingests220DevicesAndServesPaginatedQueriesWithinLatencyBudget() throws Exception {
        int deviceCount = 220;
        String payload = buildLargeScanJson("load-test-220-wave-1", deviceCount);

        long startMs = System.currentTimeMillis();
        mockMvc.perform(post("/api/scans")
                        .header("X-Agent-Token", "load-test-agent-token-000")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.devicesProcessed", is(deviceCount)))
                .andExpect(jsonPath("$.duplicate", is(false)));
        long ingestMs = System.currentTimeMillis() - startMs;

        // Idempotent duplicate replay must return 200 immediately without duplicating rows
        long dupStart = System.currentTimeMillis();
        mockMvc.perform(post("/api/scans")
                        .header("X-Agent-Token", "load-test-agent-token-000")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.duplicate", is(true)));
        long dupMs = System.currentTimeMillis() - dupStart;

        MvcResult loginRes = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"admin\",\"password\":\"admin-test-pass\"}"))
                .andExpect(status().isOk())
                .andReturn();
        String jwt = objectMapper.readTree(loginRes.getResponse().getContentAsString())
                .get("token").asText();

        long queryStart = System.currentTimeMillis();
        mockMvc.perform(get("/api/summary")
                        .header("Authorization", "Bearer " + jwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalDevices", is(deviceCount)));

        mockMvc.perform(get("/api/devices")
                        .param("page", "0")
                        .param("size", "50")
                        .header("Authorization", "Bearer " + jwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements", is(deviceCount)));
        long queryMs = System.currentTimeMillis() - queryStart;

        double throughput = deviceCount / Math.max(0.001, ingestMs / 1000.0);
        System.out.printf(
                "=== Phase 8 Load Benchmark ===%n"
                        + "Devices ingested: %d | First ingest: %d ms (%.1f devices/sec)%n"
                        + "Duplicate replay: %d ms | Summary + paginated query: %d ms%n",
                deviceCount, ingestMs, throughput, dupMs, queryMs
        );

        assertTrue(ingestMs < 15_000, "220-device ingestion exceeded 15s budget: " + ingestMs + "ms");
        assertTrue(queryMs < 3_000, "Summary + paginated query exceeded 3s budget: " + queryMs + "ms");
    }

    private String buildLargeScanJson(String scanId, int count) throws Exception {
        List<Map<String, Object>> devices = new ArrayList<>(count);
        for (int i = 1; i <= count; i++) {
            int hostOctet = 10 + i; // 11..230 inside 192.168.1.0/24
            boolean risky = (i % 10 == 0);
            Map<String, Object> dev = new LinkedHashMap<>();
            dev.put("ip", "192.168.1." + hostOctet);
            dev.put("mac", String.format("02:AA:BB:CC:%02X:%02X", (i >> 8) & 0xFF, i & 0xFF));
            dev.put("vendor", risky ? "Generic IoT Corp" : "Example Devices Inc.");
            dev.put("mac_randomized", true);
            dev.put("device_type", risky ? "camera" : "smart_plug");
            dev.put("type_confidence", 0.85);
            dev.put("fingerprint_reasons", List.of("Synthetic load-test profile"));
            dev.put("hostnames", List.of(Map.of(
                    "value", "load-device-" + i + ".lan",
                    "source", "mdns",
                    "untrusted", true
            )));
            dev.put("open_ports", risky
                    ? List.of(Map.of("port", 23, "protocol", "tcp", "state", "open", "service_guess", "telnet"))
                    : List.of(Map.of("port", 443, "protocol", "tcp", "state", "open", "service_guess", "https")));
            dev.put("risk_score", risky ? 60 : 10);
            dev.put("risk_level", risky ? "high" : "low");
            dev.put("findings", risky
                    ? List.of(Map.of(
                    "rule_id", "telnet_open",
                    "severity", "high",
                    "points", 35,
                    "title", "Unencrypted Telnet service is exposed",
                    "detail", "Port 23 accepts cleartext logins.",
                    "recommendation", "Disable Telnet or isolate the device.",
                    "evidence", Map.of("port", 23)
            ))
                    : List.of());
            devices.add(dev);
        }

        Map<String, Object> report = new LinkedHashMap<>();
        report.put("schema_version", "1.0");
        report.put("scan_id", scanId);
        report.put("agent_id", "load-test-agent");
        report.put("allowed_subnet", "192.168.1.0/24");
        report.put("demo_mode", true);
        report.put("started_at", "2026-12-21T08:00:00Z");
        report.put("finished_at", "2026-12-21T08:00:05Z");
        report.put("device_count", count);
        report.put("warnings", List.of());
        report.put("devices", devices);
        return objectMapper.writeValueAsString(report);
    }
}
