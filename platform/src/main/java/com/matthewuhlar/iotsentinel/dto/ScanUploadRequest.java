package com.matthewuhlar.iotsentinel.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Matches the JSON contract emitted by the Python home agent (ScanReport v1.0).
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record ScanUploadRequest(
        @JsonProperty("schema_version") String schemaVersion,
        @NotBlank @Size(max = 64) @JsonProperty("scan_id") String scanId,
        @NotBlank @Size(max = 128) @JsonProperty("agent_id") String agentId,
        @NotBlank @Size(max = 32) @JsonProperty("allowed_subnet") String allowedSubnet,
        @JsonProperty("demo_mode") boolean demoMode,
        @NotNull @JsonProperty("started_at") Instant startedAt,
        @NotNull @JsonProperty("finished_at") Instant finishedAt,
        @JsonProperty("device_count") int deviceCount,
        List<String> warnings,
        @Valid List<DevicePayload> devices
) {

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record UntrustedTextPayload(
            @NotBlank @Size(max = 512) String value,
            @NotBlank @Size(max = 64) String source,
            Boolean untrusted
    ) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record PortObservationPayload(
            @Min(1) @Max(65535) int port,
            String protocol,
            String state,
            @JsonProperty("service_guess") String serviceGuess,
            @Valid UntrustedTextPayload banner,
            @Valid @JsonProperty("http_title") UntrustedTextPayload httpTitle
    ) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record FindingPayload(
            @NotBlank @Size(max = 64) @JsonProperty("rule_id") String ruleId,
            @NotBlank @Size(max = 16) String severity,
            @Min(0) @Max(100) int points,
            @NotBlank @Size(max = 200) String title,
            @NotBlank @Size(max = 1024) String detail,
            Map<String, Object> evidence,
            @NotBlank @Size(max = 1024) String recommendation,
            @JsonProperty("created_by") String createdBy
    ) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record DevicePayload(
            @NotBlank @Size(max = 45) String ip,
            @Size(max = 32) String mac,
            @Size(max = 255) String vendor,
            @JsonProperty("mac_randomized") boolean macRandomized,
            @Size(max = 64) @JsonProperty("device_type") String deviceType,
            @JsonProperty("type_confidence") double typeConfidence,
            @JsonProperty("fingerprint_reasons") List<String> fingerprintReasons,
            @Valid @JsonProperty("software_hints") List<UntrustedTextPayload> softwareHints,
            @Min(0) @Max(100) @JsonProperty("risk_score") int riskScore,
            @Size(max = 16) @JsonProperty("risk_level") String riskLevel,
            @Valid List<FindingPayload> findings,
            @Valid List<UntrustedTextPayload> hostnames,
            @Valid @JsonProperty("mdns_services") List<UntrustedTextPayload> mdnsServices,
            @Valid @JsonProperty("ssdp_info") List<UntrustedTextPayload> ssdpInfo,
            @JsonProperty("discovery_sources") List<String> discoverySources,
            @Valid @JsonProperty("open_ports") List<PortObservationPayload> openPorts
    ) {}
}
