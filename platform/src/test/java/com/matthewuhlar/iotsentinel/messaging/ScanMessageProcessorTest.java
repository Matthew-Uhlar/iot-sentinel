package com.matthewuhlar.iotsentinel.messaging;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.matthewuhlar.iotsentinel.dto.ApiDtos.ScanIngestResponse;
import com.matthewuhlar.iotsentinel.security.SubnetViolationException;
import com.matthewuhlar.iotsentinel.service.AuditService;
import com.matthewuhlar.iotsentinel.service.ScanIngestionService;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class ScanMessageProcessorTest {

    @Mock private ScanIngestionService ingestionService;
    @Mock private AuditService auditService;

    private ScanMessageProcessor processor;

    private static final String VALID_JSON = """
            {
              "schema_version": "1.0",
              "scan_id": "sb-scan-1",
              "agent_id": "home-agent",
              "allowed_subnet": "192.168.1.0/24",
              "demo_mode": false,
              "started_at": "2026-12-20T12:00:00Z",
              "finished_at": "2026-12-20T12:00:05Z",
              "device_count": 0,
              "warnings": [],
              "devices": []
            }
            """;

    @BeforeEach
    void setUp() {
        ObjectMapper mapper = new ObjectMapper().registerModule(new JavaTimeModule());
        Validator validator = Validation.buildDefaultValidatorFactory().getValidator();
        processor = new ScanMessageProcessor(mapper, validator, ingestionService, auditService);
    }

    @Test
    void completesValidMessageAndIdempotentDuplicate() {
        when(ingestionService.ingest(any(), eq("servicebus-agent")))
                .thenReturn(new ScanIngestResponse(1L, "sb-scan-1", false, 0, 0, Instant.now()))
                .thenReturn(new ScanIngestResponse(1L, "sb-scan-1", true, 0, 0, Instant.now()));

        var first = processor.process(VALID_JSON, "msg-1");
        var second = processor.process(VALID_JSON, "msg-2");

        assertEquals(ScanMessageProcessor.Outcome.COMPLETED, first.outcome());
        assertEquals(ScanMessageProcessor.Outcome.DUPLICATE_COMPLETED, second.outcome());
    }

    @Test
    void deadLettersMalformedJsonAndValidationErrors() {
        var badJson = processor.process("{not-json", "msg-bad");
        assertEquals(ScanMessageProcessor.Outcome.DEAD_LETTER, badJson.outcome());
        assertEquals("InvalidJson", badJson.deadLetterReason());

        var missingFields = processor.process("{\"scan_id\":\"\"}", "msg-invalid");
        assertEquals(ScanMessageProcessor.Outcome.DEAD_LETTER, missingFields.outcome());
        assertEquals("ValidationFailed", missingFields.deadLetterReason());

        verifyNoInteractions(ingestionService);
    }

    @Test
    void deadLettersSubnetViolationsAndRecordsAuditLog() {
        when(ingestionService.ingest(any(), eq("servicebus-agent")))
                .thenThrow(new SubnetViolationException("Outside allowed subnet"));

        var result = processor.process(VALID_JSON, "msg-subnet");

        assertEquals(ScanMessageProcessor.Outcome.DEAD_LETTER, result.outcome());
        assertEquals("SubnetViolation", result.deadLetterReason());
        verify(auditService).record(eq("servicebus-agent"), eq("servicebus_subnet_violation"), anyMap());
    }
}
