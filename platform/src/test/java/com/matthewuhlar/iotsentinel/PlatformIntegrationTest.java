package com.matthewuhlar.iotsentinel;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.matthewuhlar.iotsentinel.repository.AuditLogRepository;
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

import static org.hamcrest.Matchers.*;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
@TestPropertySource(properties = {
        "app.security.allowed-subnet=192.168.1.0/24",
        "app.security.agent-api-token=test-agent-token-123",
        "app.security.jwt-secret=integration-test-jwt-secret-must-be-at-least-32-chars",
        "app.security.local-users.admin-username=admin",
        "app.security.local-users.admin-password=admin-test-pass",
        "app.security.local-users.viewer-username=viewer",
        "app.security.local-users.viewer-password=viewer-test-pass"
})
class PlatformIntegrationTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine");

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private AuditLogRepository auditLogRepository;

    @Test
    void fullScanIngestionSecurityAndQueryLifecycle() throws Exception {
        // 1. Unauthenticated requests are blocked
        mockMvc.perform(get("/api/devices"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/api/scans")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isUnauthorized());

        // 2. Out-of-subnet scan payload is rejected with 400 SubnetViolation
        String badSubnetScan = """
                {
                  "schema_version": "1.0",
                  "scan_id": "scan-illegal-01",
                  "agent_id": "test-agent",
                  "allowed_subnet": "8.8.8.0/24",
                  "demo_mode": false,
                  "started_at": "2026-12-20T12:00:00Z",
                  "finished_at": "2026-12-20T12:00:10Z",
                  "device_count": 0,
                  "warnings": [],
                  "devices": []
                }
                """;
        mockMvc.perform(post("/api/scans")
                        .header("X-Agent-Token", "test-agent-token-123")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(badSubnetScan))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("SubnetViolation"));

        // 3. Valid initial scan upload succeeds with 201 Created
        String scanOne = """
                {
                  "schema_version": "1.0",
                  "scan_id": "scan-it-001",
                  "agent_id": "home-agent-test",
                  "allowed_subnet": "192.168.1.0/24",
                  "demo_mode": true,
                  "started_at": "2026-12-20T12:00:00Z",
                  "finished_at": "2026-12-20T12:00:12Z",
                  "device_count": 1,
                  "warnings": [],
                  "devices": [
                    {
                      "ip": "192.168.1.42",
                      "mac": "00:1A:2B:00:00:01",
                      "vendor": "Synthetic Camera Corp",
                      "mac_randomized": false,
                      "device_type": "camera",
                      "type_confidence": 0.95,
                      "fingerprint_reasons": ["RTSP port 554 open"],
                      "software_hints": [{"value": "Boa/0.94.14rc21", "source": "http_server_header", "untrusted": true}],
                      "risk_score": 70,
                      "risk_level": "critical",
                      "findings": [
                        {
                          "rule_id": "telnet_open",
                          "severity": "high",
                          "points": 45,
                          "title": "Telnet port 23 is open",
                          "detail": "Telnet uses plaintext credentials.",
                          "evidence": {"port": 23},
                          "recommendation": "Disable Telnet or isolate device.",
                          "created_by": "rule"
                        }
                      ],
                      "hostnames": [{"value": "front-door-cam.local", "source": "mdns", "untrusted": true}],
                      "mdns_services": [],
                      "ssdp_info": [],
                      "discovery_sources": ["arp", "mdns"],
                      "open_ports": [{"port": 23, "protocol": "tcp", "state": "open", "service_guess": "telnet"}]
                    }
                  ]
                }
                """;
        mockMvc.perform(post("/api/scans")
                        .header("X-Agent-Token", "test-agent-token-123")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(scanOne))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.duplicate").value(false))
                .andExpect(jsonPath("$.devicesProcessed").value(1))
                .andExpect(jsonPath("$.alertsCreated").value(1));

        // 4. Re-sending the same scan_id is idempotent (200 OK, duplicate=true)
        mockMvc.perform(post("/api/scans")
                        .header("X-Agent-Token", "test-agent-token-123")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(scanOne))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.duplicate").value(true));

        // 5. Second scan introducing a new unknown device triggers a new_device alert
        String scanTwo = """
                {
                  "schema_version": "1.0",
                  "scan_id": "scan-it-002",
                  "agent_id": "home-agent-test",
                  "allowed_subnet": "192.168.1.0/24",
                  "demo_mode": true,
                  "started_at": "2026-12-20T12:15:00Z",
                  "finished_at": "2026-12-20T12:15:10Z",
                  "device_count": 1,
                  "warnings": [],
                  "devices": [
                    {
                      "ip": "192.168.1.99",
                      "mac": "C6:11:22:33:44:55",
                      "vendor": null,
                      "mac_randomized": true,
                      "device_type": "unknown",
                      "type_confidence": 0.0,
                      "fingerprint_reasons": ["Randomized MAC"],
                      "software_hints": [],
                      "risk_score": 20,
                      "risk_level": "medium",
                      "findings": [],
                      "hostnames": [],
                      "mdns_services": [],
                      "ssdp_info": [],
                      "discovery_sources": ["arp"],
                      "open_ports": []
                    }
                  ]
                }
                """;
        mockMvc.perform(post("/api/scans")
                        .header("X-Agent-Token", "test-agent-token-123")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(scanTwo))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.alertsCreated").value(1));

        // 6. Login as VIEWER and ADMIN
        String viewerToken = loginAndExtractToken("viewer", "viewer-test-pass");
        String adminToken = loginAndExtractToken("admin", "admin-test-pass");

        // 7. Viewer can query summary, paginated/filtered devices, detail, findings and alerts
        mockMvc.perform(get("/api/summary").header("Authorization", "Bearer " + viewerToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalDevices").value(2))
                .andExpect(jsonPath("$.highOrCriticalDevices").value(1))
                .andExpect(jsonPath("$.unacknowledgedAlerts").value(2));

        MvcResult devicesRes = mockMvc.perform(get("/api/devices?deviceType=camera")
                        .header("Authorization", "Bearer " + viewerToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].ip").value("192.168.1.42"))
                .andReturn();

        Long cameraId = objectMapper.readTree(devicesRes.getResponse().getContentAsString())
                .get("content").get(0).get("id").asLong();

        mockMvc.perform(get("/api/devices/" + cameraId)
                        .header("Authorization", "Bearer " + viewerToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.hostname").value("front-door-cam.local"))
                .andExpect(jsonPath("$.observations", hasSize(1)))
                .andExpect(jsonPath("$.findings", hasSize(1)));

        MvcResult alertsRes = mockMvc.perform(get("/api/alerts?acknowledged=false")
                        .header("Authorization", "Bearer " + viewerToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(2))
                .andReturn();

        Long alertId = objectMapper.readTree(alertsRes.getResponse().getContentAsString())
                .get("content").get(0).get("id").asLong();

        // 8. Viewer is forbidden from mutating alerts or devices
        mockMvc.perform(post("/api/alerts/" + alertId + "/acknowledge")
                        .header("Authorization", "Bearer " + viewerToken))
                .andExpect(status().isForbidden());

        mockMvc.perform(patch("/api/devices/" + cameraId + "/status")
                        .header("Authorization", "Bearer " + viewerToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"flagged\"}"))
                .andExpect(status().isForbidden());

        // 9. Admin can acknowledge alerts and update device status
        mockMvc.perform(post("/api/alerts/" + alertId + "/acknowledge")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.acknowledged").value(true))
                .andExpect(jsonPath("$.acknowledgedBy").value("admin"));

        mockMvc.perform(patch("/api/devices/" + cameraId + "/status")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"flagged\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("flagged"));

        assertTrue(auditLogRepository.count() >= 4);
    }

    private String loginAndExtractToken(String username, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"" + username + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token", not(emptyString())))
                .andReturn();
        JsonNode json = objectMapper.readTree(result.getResponse().getContentAsString());
        return json.get("token").asText();
    }
}
