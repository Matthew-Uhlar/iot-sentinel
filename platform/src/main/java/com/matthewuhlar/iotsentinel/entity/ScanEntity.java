package com.matthewuhlar.iotsentinel.entity;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;

@Entity
@Table(name = "scan")
public class ScanEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "external_scan_id", nullable = false, unique = true, length = 64)
    private String externalScanId;

    @Column(name = "started_at", nullable = false)
    private Instant startedAt;

    @Column(name = "finished_at", nullable = false)
    private Instant finishedAt;

    @Column(name = "device_count", nullable = false)
    private int deviceCount;

    @Column(name = "source_agent", nullable = false, length = 128)
    private String sourceAgent;

    @Column(name = "allowed_subnet", nullable = false, length = 32)
    private String allowedSubnet;

    @Column(name = "demo_mode", nullable = false)
    private boolean demoMode;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(nullable = false, columnDefinition = "jsonb")
    private JsonNode warnings;

    @Column(name = "ingested_at", nullable = false)
    private Instant ingestedAt = Instant.now();

    public Long getId() { return id; }
    public String getExternalScanId() { return externalScanId; }
    public void setExternalScanId(String externalScanId) { this.externalScanId = externalScanId; }
    public Instant getStartedAt() { return startedAt; }
    public void setStartedAt(Instant startedAt) { this.startedAt = startedAt; }
    public Instant getFinishedAt() { return finishedAt; }
    public void setFinishedAt(Instant finishedAt) { this.finishedAt = finishedAt; }
    public int getDeviceCount() { return deviceCount; }
    public void setDeviceCount(int deviceCount) { this.deviceCount = deviceCount; }
    public String getSourceAgent() { return sourceAgent; }
    public void setSourceAgent(String sourceAgent) { this.sourceAgent = sourceAgent; }
    public String getAllowedSubnet() { return allowedSubnet; }
    public void setAllowedSubnet(String allowedSubnet) { this.allowedSubnet = allowedSubnet; }
    public boolean isDemoMode() { return demoMode; }
    public void setDemoMode(boolean demoMode) { this.demoMode = demoMode; }
    public JsonNode getWarnings() { return warnings; }
    public void setWarnings(JsonNode warnings) { this.warnings = warnings; }
    public Instant getIngestedAt() { return ingestedAt; }
    public void setIngestedAt(Instant ingestedAt) { this.ingestedAt = ingestedAt; }
}
