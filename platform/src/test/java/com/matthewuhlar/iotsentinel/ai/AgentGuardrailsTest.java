package com.matthewuhlar.iotsentinel.ai;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.matthewuhlar.iotsentinel.ai.AgentFindingValidator.AgentFindingSubmission;
import com.matthewuhlar.iotsentinel.ai.LlmClient.LlmTurnResponse;
import com.matthewuhlar.iotsentinel.ai.LlmClient.ToolCallRequest;
import com.matthewuhlar.iotsentinel.config.AiAgentProperties;
import com.matthewuhlar.iotsentinel.entity.AgentRunEntity;
import com.matthewuhlar.iotsentinel.entity.DeviceEntity;
import com.matthewuhlar.iotsentinel.repository.*;
import com.matthewuhlar.iotsentinel.security.SubnetGuardService;
import com.matthewuhlar.iotsentinel.service.AuditService;
import com.matthewuhlar.iotsentinel.service.LiveEventService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AgentGuardrailsTest {

    @Mock private DeviceRepository deviceRepository;
    @Mock private ObservationRepository observationRepository;
    @Mock private FindingRepository findingRepository;
    @Mock private ActionRepository actionRepository;
    @Mock private AgentRunRepository agentRunRepository;
    @Mock private AuditService auditService;
    @Mock private LiveEventService liveEventService;

    @Test
    void findingValidatorRejectsInvalidSchemaAndBadCveIds() {
        AgentFindingValidator validator = new AgentFindingValidator();

        var valid = validator.validate(new AgentFindingSubmission(
                1L, "telnet_exposed", "high", List.of("CVE-2017-9833"),
                "Telnet open", "Port 23 transmits credentials in plaintext across the LAN.",
                "Disable Telnet immediately.", Map.of("port", 23), 0.95
        ));
        assertTrue(valid.valid());

        var invalid = validator.validate(new AgentFindingSubmission(
                1L, "telnet_exposed", "mega-critical", List.of("NOT-A-CVE"),
                "Short", "Too short", "Fix", Map.of(), 1.5
        ));
        assertFalse(invalid.valid());
        assertTrue(invalid.errors().size() >= 4);
    }

    @Test
    void nvdCveClientCachesLookupsAndMatchesKnownEmbeddedCves() {
        AiAgentProperties props = new AiAgentProperties();
        props.setNvdLiveEnabled(false);
        NvdCveClient client = new NvdCveClient(props, new ObjectMapper());

        var first = client.lookup("Allegro", "RomPager", "4.07");
        assertFalse(first.fromCache());
        assertTrue(first.cves().stream().anyMatch(c -> "CVE-2014-9222".equals(c.cveId())));

        var second = client.lookup("Allegro", "RomPager", "4.07");
        assertTrue(second.fromCache());
        assertEquals(first.cves(), second.cves());
    }

    @Test
    void toolExecutorBlocksDisallowedToolsArbitraryUrlsAndDisallowedChecks() {
        ObjectMapper mapper = new ObjectMapper();
        NvdCveClient nvd = new NvdCveClient(new AiAgentProperties(), mapper);
        AgentToolExecutor executor = new AgentToolExecutor(
                deviceRepository, observationRepository, findingRepository, actionRepository,
                nvd, new AgentFindingValidator(), new SubnetGuardService("192.168.1.0/24"),
                auditService, mapper, null
        );

        var shellAttempt = executor.execute("shell_exec", Map.of("cmd", "rm -rf /"), "ai-agent");
        assertFalse(shellAttempt.ok());
        assertTrue(shellAttempt.errorMessage().contains("not on the allow-list"));

        var ssrfAttempt = executor.execute("get_vendor_advisory", Map.of("vendor", "http://169.254.169.254/latest"), "ai-agent");
        assertFalse(ssrfAttempt.ok());
        assertTrue(ssrfAttempt.errorMessage().contains("Arbitrary URLs are forbidden"));

        var badCheck = executor.execute("request_safe_check", Map.of("device_id", 1L, "check", "brute_force_ssh"), "ai-agent");
        assertFalse(badCheck.ok());
        assertTrue(badCheck.errorMessage().contains("Refused safe check"));
    }

    @Test
    void investigationRetriesValidationOnceThenMarksNeedsReview() {
        ObjectMapper mapper = new ObjectMapper();
        AiAgentProperties props = new AiAgentProperties();
        props.setMaxSteps(6);
        NvdCveClient nvd = new NvdCveClient(props, mapper);

        DeviceEntity device = new DeviceEntity();
        device.setIp("192.168.1.42");
        device.setDeviceType("camera");
        when(deviceRepository.findById(42L)).thenReturn(Optional.of(device));
        when(agentRunRepository.sumTokensSince(any())).thenReturn(0L);
        when(agentRunRepository.save(any())).thenAnswer(inv -> inv.getArgument(0, AgentRunEntity.class));

        AgentToolExecutor executor = new AgentToolExecutor(
                deviceRepository, observationRepository, findingRepository, actionRepository,
                nvd, new AgentFindingValidator(), new SubnetGuardService("192.168.1.0/24"),
                auditService, mapper, null
        );

        // Adversarial / broken LLM that repeatedly submits invalid findings
        LlmClient brokenLlm = new LlmClient() {
            @Override
            public String providerName() { return "broken-test-llm"; }

            @Override
            public LlmTurnResponse nextTurn(String systemPrompt, List<ConversationMessage> messages, List<ToolDefinition> tools) {
                return new LlmTurnResponse(false, null, List.of(
                        new ToolCallRequest("bad-1", "submit_finding", Map.of(
                                "device_id", 42L,
                                "severity", "invalid-level",
                                "confidence", 99.0
                        ))
                ), 50);
            }
        };

        AiInvestigationService service = new AiInvestigationService(
                props, deviceRepository, agentRunRepository, executor,
                new DeterministicMockLlmClient(mapper),
                new AnthropicLlmClient(props, mapper),
                new AzureOpenAiLlmClient(props, mapper),
                auditService, liveEventService, mapper
        );

        var run = service.investigateDeviceWithClient(42L, "admin", brokenLlm);
        assertEquals("needs_review", run.outcome());
        assertEquals(2, run.steps());
    }
}
