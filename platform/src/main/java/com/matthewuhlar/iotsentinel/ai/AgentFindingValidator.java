package com.matthewuhlar.iotsentinel.ai;

import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Enforces strict schema validation on every finding submitted by the AI agent.
 * Invalid outputs are rejected with specific errors so the agent loop retries
 * once before marking the run "needs_review".
 */
@Component
public class AgentFindingValidator {

    private static final Set<String> VALID_SEVERITIES = Set.of("low", "medium", "high", "critical");
    private static final Pattern CVE_PATTERN = Pattern.compile("^CVE-\\d{4}-\\d{4,7}$");

    public ValidationResult validate(AgentFindingSubmission submission) {
        List<String> errors = new ArrayList<>();
        if (submission == null) {
            return ValidationResult.invalid(List.of("Finding payload cannot be null."));
        }
        if (submission.deviceId() == null || submission.deviceId() <= 0) {
            errors.add("device_id must be a positive integer.");
        }
        if (isBlank(submission.type()) || submission.type().length() > 64) {
            errors.add("type is required (max 64 chars).");
        }
        String sev = submission.severity() != null ? submission.severity().trim().toLowerCase(Locale.ROOT) : "";
        if (!VALID_SEVERITIES.contains(sev)) {
            errors.add("severity must be one of: low, medium, high, critical.");
        }
        if (isBlank(submission.title()) || submission.title().length() > 200) {
            errors.add("title is required (max 200 chars).");
        }
        if (isBlank(submission.explanation()) || submission.explanation().length() < 15) {
            errors.add("explanation must be a clear plain-English justification (at least 15 chars).");
        }
        if (isBlank(submission.recommendation()) || submission.recommendation().length() < 10) {
            errors.add("recommendation is required (at least 10 chars).");
        }
        if (submission.confidence() == null || submission.confidence() < 0.0 || submission.confidence() > 1.0) {
            errors.add("confidence must be a number between 0.0 and 1.0.");
        }
        if (submission.evidence() == null || submission.evidence().isEmpty()) {
            errors.add("evidence must be a non-empty JSON object citing observed facts.");
        }
        if (submission.cveIds() != null) {
            for (String cve : submission.cveIds()) {
                if (cve == null || !CVE_PATTERN.matcher(cve.trim().toUpperCase(Locale.ROOT)).matches()) {
                    errors.add("Invalid CVE ID format: '" + cve + "'. Expected CVE-YYYY-NNNN.");
                }
            }
        }
        return errors.isEmpty() ? ValidationResult.ok() : ValidationResult.invalid(errors);
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    public record AgentFindingSubmission(
            Long deviceId,
            String type,
            String severity,
            List<String> cveIds,
            String title,
            String explanation,
            String recommendation,
            Map<String, Object> evidence,
            Double confidence
    ) {}

    public record ValidationResult(boolean valid, List<String> errors) {
        static ValidationResult ok() {
            return new ValidationResult(true, List.of());
        }

        static ValidationResult invalid(List<String> errors) {
            return new ValidationResult(false, errors);
        }
    }
}
