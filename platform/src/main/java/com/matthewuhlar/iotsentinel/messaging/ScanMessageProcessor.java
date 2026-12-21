package com.matthewuhlar.iotsentinel.messaging;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.matthewuhlar.iotsentinel.dto.ApiDtos.ScanIngestResponse;
import com.matthewuhlar.iotsentinel.dto.ScanUploadRequest;
import com.matthewuhlar.iotsentinel.security.SubnetViolationException;
import com.matthewuhlar.iotsentinel.service.AuditService;
import com.matthewuhlar.iotsentinel.service.ScanIngestionService;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validator;
import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Transport-agnostic processor for queued scan-report JSON payloads.
 * Decides cleanly between message completion, idempotent skip, dead-lettering
 * (malformed or out-of-subnet poison messages) and transient retry.
 */
@Service
public class ScanMessageProcessor {

    private final ObjectMapper objectMapper;
    private final Validator validator;
    private final ScanIngestionService scanIngestionService;
    private final AuditService auditService;

    public ScanMessageProcessor(
            ObjectMapper objectMapper,
            Validator validator,
            ScanIngestionService scanIngestionService,
            AuditService auditService
    ) {
        this.objectMapper = objectMapper;
        this.validator = validator;
        this.scanIngestionService = scanIngestionService;
        this.auditService = auditService;
    }

    public ProcessResult process(String rawJson, String messageId) {
        ScanUploadRequest request;
        try {
            request = objectMapper.readValue(rawJson, ScanUploadRequest.class);
        } catch (JsonProcessingException ex) {
            return ProcessResult.deadLetter(
                    "InvalidJson",
                    "Failed to deserialize scan report JSON: " + ex.getOriginalMessage()
            );
        }

        Set<ConstraintViolation<ScanUploadRequest>> violations = validator.validate(request);
        if (!violations.isEmpty()) {
            String detail = violations.stream()
                    .map(v -> v.getPropertyPath() + ": " + v.getMessage())
                    .collect(Collectors.joining("; "));
            return ProcessResult.deadLetter("ValidationFailed", detail);
        }

        try {
            ScanIngestResponse response = scanIngestionService.ingest(request, "servicebus-agent");
            if (response.duplicate()) {
                return new ProcessResult(Outcome.DUPLICATE_COMPLETED, null, "Duplicate scan skipped idempotently.");
            }
            return new ProcessResult(Outcome.COMPLETED, null, "Ingested scan " + response.externalScanId());
        } catch (SubnetViolationException ex) {
            auditService.record("servicebus-agent", "servicebus_subnet_violation", Map.of(
                    "messageId", messageId != null ? messageId : "",
                    "reason", ex.getMessage()
            ));
            return ProcessResult.deadLetter("SubnetViolation", ex.getMessage());
        }
    }

    public enum Outcome {
        COMPLETED,
        DUPLICATE_COMPLETED,
        DEAD_LETTER
    }

    public record ProcessResult(Outcome outcome, String deadLetterReason, String description) {
        static ProcessResult deadLetter(String reason, String description) {
            return new ProcessResult(Outcome.DEAD_LETTER, reason, description);
        }
    }
}
