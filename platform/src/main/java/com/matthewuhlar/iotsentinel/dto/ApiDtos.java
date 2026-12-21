package com.matthewuhlar.iotsentinel.dto;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

import java.time.Instant;
import java.util.List;
import java.util.Map;

public final class ApiDtos {

    private ApiDtos() {}

    public record ScanIngestResponse(
            Long scanDbId,
            String externalScanId,
            boolean duplicate,
            int devicesProcessed,
            int alertsCreated,
            Instant ingestedAt
    ) {}

    public record DeviceSummaryDto(
            Long id,
            String mac,
            String ip,
            String hostname,
            String vendor,
            boolean macRandomized,
            String deviceType,
            double typeConfidence,
            Instant firstSeen,
            Instant lastSeen,
            int riskScore,
            String riskLevel,
            String status,
            JsonNode latestOpenPorts,
            long openFindingsCount
    ) {}

    public record ObservationDto(
            Long id,
            Long scanId,
            Instant observedAt,
            JsonNode openPorts,
            JsonNode services,
            JsonNode banners
    ) {}

    public record FindingDto(
            Long id,
            Long deviceId,
            String deviceIp,
            String deviceHostname,
            String ruleId,
            String type,
            String severity,
            int points,
            String cveId,
            String title,
            String detail,
            JsonNode evidence,
            String recommendation,
            String createdBy,
            String status,
            Instant createdAt,
            Instant updatedAt
    ) {}

    public record AlertDto(
            Long id,
            Long deviceId,
            String deviceIp,
            String deviceHostname,
            String kind,
            String message,
            Instant createdAt,
            boolean acknowledged,
            Instant acknowledgedAt,
            String acknowledgedBy
    ) {}

    public record ActionDto(
            Long id,
            Long deviceId,
            String deviceIp,
            String deviceHostname,
            String kind,
            String reason,
            String requestedBy,
            String approvedBy,
            String status,
            JsonNode result,
            Instant createdAt,
            Instant updatedAt
    ) {}

    public record AgentRunDto(
            Long id,
            Long deviceId,
            String deviceIp,
            String deviceHostname,
            Instant startedAt,
            Instant finishedAt,
            int steps,
            JsonNode toolCalls,
            int tokens,
            String outcome
    ) {}

    public record AgentBudgetDto(
            String provider,
            long tokensUsedToday,
            int dailyTokenBudget,
            long tokensRemaining,
            int maxStepsPerRun,
            int maxTokensPerRun
    ) {}

    public record DeviceDetailDto(
            Long id,
            String mac,
            String ip,
            String hostname,
            String vendor,
            boolean macRandomized,
            String deviceType,
            double typeConfidence,
            String osGuess,
            Instant firstSeen,
            Instant lastSeen,
            int riskScore,
            String riskLevel,
            String status,
            JsonNode fingerprintReasons,
            JsonNode softwareHints,
            List<ObservationDto> observations,
            List<FindingDto> findings,
            List<AlertDto> alerts,
            List<ActionDto> proposedActions,
            List<AgentRunDto> agentRuns
    ) {}

    public record ScanSummaryDto(
            Long id,
            String externalScanId,
            Instant startedAt,
            Instant finishedAt,
            int deviceCount,
            String sourceAgent,
            String allowedSubnet,
            boolean demoMode,
            JsonNode warnings,
            Instant ingestedAt
    ) {}

    public record DashboardSummaryDto(
            long totalDevices,
            long highOrCriticalDevices,
            long mediumRiskDevices,
            long lowRiskDevices,
            long openFindings,
            long unacknowledgedAlerts,
            long pendingActions,
            ScanSummaryDto latestScan,
            Map<String, Long> devicesByType
    ) {}

    public record UpdateDeviceStatusRequest(
            @NotBlank
            @Pattern(regexp = "active|trusted|flagged|isolated", message = "Status must be active, trusted, flagged or isolated")
            String status
    ) {}

    public record UpdateFindingStatusRequest(
            @NotBlank
            @Pattern(regexp = "open|acknowledged|resolved|false_positive", message = "Status must be open, acknowledged, resolved or false_positive")
            String status
    ) {}

    public record ProposeActionRequest(
            @jakarta.validation.constraints.NotNull(message = "deviceId is required")
            Long deviceId,
            @NotBlank
            @Pattern(regexp = "isolate|block|monitor", message = "kind must be isolate, block or monitor")
            String kind,
            @NotBlank
            @jakarta.validation.constraints.Size(min = 10, max = 1000, message = "reason must be 10 to 1000 characters")
            String reason
    ) {}

    public record ActionDecisionRequest(
            @jakarta.validation.constraints.Size(max = 500, message = "note must be at most 500 characters")
            String note
    ) {}

    public record ActionResultRequest(
            @NotBlank
            @Pattern(regexp = "apply|undo", message = "operation must be apply or undo")
            String operation,
            boolean success,
            @NotBlank
            @jakarta.validation.constraints.Size(max = 64)
            String enforcer,
            @NotBlank
            @jakarta.validation.constraints.Size(max = 1000)
            String summary,
            Map<String, Object> details
    ) {}

    public record ApiErrorResponse(
            String error,
            String message,
            Instant timestamp
    ) {}
}
