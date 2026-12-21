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

import java.util.List;

import static org.hamcrest.Matchers.*;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
@TestPropertySource(properties = {
        "app.security.allowed-subnet=192.168.1.0/24",
        "app.security.agent-api-token=test-agent-token-phase7",
        "app.security.jwt-secret=unit-test-only-placeholder-0000000000000000",
        "app.security.local-users.admin-username=admin",
        "app.security.local-users.admin-password=admin-test-pass",
        "app.security.local-users.viewer-username=viewer",
        "app.security.local-users.viewer-password=viewer-test-pass"
})
class ActionWorkflowTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine");

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private AuditLogRepository auditLogRepository;

    @Test
    void approvalGatedIsolationRejectUndoAndAgentCallbackEnforceRbacAndAudit() throws Exception {
        // Seed a risky synthetic camera via agent token
        String scanPayload = """
                {
                  "schema_version": "1.0",
                  "scan_id": "scan-phase7-01",
                  "agent_id": "test-agent-demo",
                  "allowed_subnet": "192.168.1.0/24",
                  "demo_mode": true,
                  "started_at": "2026-12-21T08:00:00Z",
                  "finished_at": "2026-12-21T08:00:10Z",
                  "device_count": 1,
                  "warnings": [],
                  "devices": [
                    {
                      "ip": "192.168.1.42",
                      "mac": "00:1A:2B:1B:F8:F2",
                      "vendor": "Ayecom Technology Co., Ltd.",
                      "mac_randomized": false,
                      "device_type": "camera",
                      "type_confidence": 0.99,
                      "fingerprint_reasons": ["RTSP 554 open"],
                      "hostnames": [{"value": "Front-Door-Camera.local", "source": "mdns", "untrusted": true}],
                      "open_ports": [{"port": 23, "protocol": "tcp", "state": "open", "service_guess": "telnet"}],
                      "risk_score": 85,
                      "risk_level": "critical",
                      "findings": [
                        {
                          "rule_id": "telnet_open",
                          "severity": "high",
                          "points": 35,
                          "title": "Unencrypted Telnet service is exposed",
                          "detail": "Port 23 accepts cleartext logins.",
                          "recommendation": "Disable Telnet or isolate the camera.",
                          "evidence": {"port": 23}
                        }
                      ]
                    }
                  ]
                }
                """;

        mockMvc.perform(post("/api/scans")
                        .header("X-Agent-Token", "test-agent-token-phase7")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(scanPayload))
                .andExpect(status().isCreated());

        String adminJwt = loginAndGetToken("admin", "admin-test-pass");
        String viewerJwt = loginAndGetToken("viewer", "viewer-test-pass");

        MvcResult devicesRes = mockMvc.perform(get("/api/devices")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andReturn();
        long deviceId = objectMapper.readTree(devicesRes.getResponse().getContentAsString())
                .get("content").get(0).get("id").asLong();

        // 1. Propose isolation action as ADMIN
        String proposeBody = """
                {
                  "deviceId": %d,
                  "kind": "isolate",
                  "reason": "Camera exposes unencrypted Telnet port 23 on home LAN."
                }
                """.formatted(deviceId);

        MvcResult proposeRes = mockMvc.perform(post("/api/actions")
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(proposeBody))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.status", is("pending")))
                .andExpect(jsonPath("$.kind", is("isolate")))
                .andReturn();
        long actionId = objectMapper.readTree(proposeRes.getResponse().getContentAsString()).get("id").asLong();

        // Summary reflects 1 pending action
        mockMvc.perform(get("/api/summary")
                        .header("Authorization", "Bearer " + viewerJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.pendingActions", is(1)));

        // 2. VIEWER can read actions but CANNOT approve, reject or undo (403 Forbidden)
        mockMvc.perform(get("/api/actions")
                        .header("Authorization", "Bearer " + viewerJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content", hasSize(1)));

        mockMvc.perform(post("/api/actions/" + actionId + "/approve")
                        .header("Authorization", "Bearer " + viewerJwt))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/api/actions/" + actionId + "/reject")
                        .header("Authorization", "Bearer " + viewerJwt))
                .andExpect(status().isForbidden());

        // 3. Home agent token CANNOT self-approve actions (403 Forbidden)
        mockMvc.perform(post("/api/actions/" + actionId + "/approve")
                        .header("X-Agent-Token", "test-agent-token-phase7"))
                .andExpect(status().isForbidden());

        // 4. ADMIN approves -> simulated execution completes and device becomes isolated
        mockMvc.perform(post("/api/actions/" + actionId + "/approve")
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"note\":\"Verified camera is not critical overnight\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status", is("completed")))
                .andExpect(jsonPath("$.approvedBy", is("admin")))
                .andExpect(jsonPath("$.result.mode", is("simulated")));

        mockMvc.perform(get("/api/devices/" + deviceId)
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status", is("isolated")));

        // Re-approving an already-completed action returns 409 Conflict
        mockMvc.perform(post("/api/actions/" + actionId + "/approve")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isConflict());

        // 5. ADMIN clicks One-Click Undo -> action reverted and device restored to flagged (open finding exists)
        mockMvc.perform(post("/api/actions/" + actionId + "/undo")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status", is("reverted")))
                .andExpect(jsonPath("$.result.restoredDeviceStatus", is("flagged")));

        mockMvc.perform(get("/api/devices/" + deviceId)
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status", is("flagged")));

        // 6. Rejection flow leaves device untouched
        MvcResult propose2 = mockMvc.perform(post("/api/actions")
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "deviceId": %d,
                                  "kind": "block",
                                  "reason": "Block outbound DNS while checking firmware update."
                                }
                                """.formatted(deviceId)))
                .andExpect(status().isCreated())
                .andReturn();
        long action2Id = objectMapper.readTree(propose2.getResponse().getContentAsString()).get("id").asLong();

        mockMvc.perform(post("/api/actions/" + action2Id + "/reject")
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"note\":\"Need camera live today\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status", is("rejected")));

        // 7. Home agent callback reports real enforcer apply + undo results
        mockMvc.perform(post("/api/actions/" + action2Id + "/result")
                        .header("X-Agent-Token", "test-agent-token-phase7")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "operation": "apply",
                                  "success": true,
                                  "enforcer": "pihole",
                                  "summary": "Assigned 192.168.1.42 to Pi-hole group iot-sentinel-isolated.",
                                  "details": {"group": "iot-sentinel-isolated"}
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status", is("completed")))
                .andExpect(jsonPath("$.result.enforcer", is("pihole")));

        mockMvc.perform(post("/api/actions/" + action2Id + "/result")
                        .header("X-Agent-Token", "test-agent-token-phase7")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "operation": "undo",
                                  "success": true,
                                  "enforcer": "pihole",
                                  "summary": "Restored 192.168.1.42 to default Pi-hole group."
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status", is("reverted")));

        // 8. Verify immutable audit trail captured every lifecycle event
        List<String> events = auditLogRepository.findAll().stream()
                .map(a -> a.getEvent())
                .toList();
        assertTrue(events.contains("action_proposed"));
        assertTrue(events.contains("action_approved_and_simulated"));
        assertTrue(events.contains("action_reverted"));
        assertTrue(events.contains("action_rejected"));
        assertTrue(events.contains("action_result_reported"));
    }

    private String loginAndGetToken(String username, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"" + username + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode json = objectMapper.readTree(result.getResponse().getContentAsString());
        return json.get("token").asText();
    }
}
