package com.matthewuhlar.iotsentinel.entity;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;

@Entity
@Table(name = "device")
public class DeviceEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(length = 32)
    private String mac;

    @Column(nullable = false, length = 45)
    private String ip;

    @Column(length = 255)
    private String hostname;

    @Column(length = 255)
    private String vendor;

    @Column(name = "mac_randomized", nullable = false)
    private boolean macRandomized;

    @Column(name = "device_type", nullable = false, length = 64)
    private String deviceType = "unknown";

    @Column(name = "type_confidence", nullable = false)
    private double typeConfidence;

    @Column(name = "os_guess", length = 128)
    private String osGuess;

    @Column(name = "first_seen", nullable = false)
    private Instant firstSeen = Instant.now();

    @Column(name = "last_seen", nullable = false)
    private Instant lastSeen = Instant.now();

    @Column(name = "risk_score", nullable = false)
    private int riskScore;

    @Column(name = "risk_level", nullable = false, length = 16)
    private String riskLevel = "low";

    @Column(nullable = false, length = 32)
    private String status = "active";

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "fingerprint_reasons", nullable = false, columnDefinition = "jsonb")
    private JsonNode fingerprintReasons;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "software_hints", nullable = false, columnDefinition = "jsonb")
    private JsonNode softwareHints;

    public Long getId() { return id; }
    public String getMac() { return mac; }
    public void setMac(String mac) { this.mac = mac; }
    public String getIp() { return ip; }
    public void setIp(String ip) { this.ip = ip; }
    public String getHostname() { return hostname; }
    public void setHostname(String hostname) { this.hostname = hostname; }
    public String getVendor() { return vendor; }
    public void setVendor(String vendor) { this.vendor = vendor; }
    public boolean isMacRandomized() { return macRandomized; }
    public void setMacRandomized(boolean macRandomized) { this.macRandomized = macRandomized; }
    public String getDeviceType() { return deviceType; }
    public void setDeviceType(String deviceType) { this.deviceType = deviceType; }
    public double getTypeConfidence() { return typeConfidence; }
    public void setTypeConfidence(double typeConfidence) { this.typeConfidence = typeConfidence; }
    public String getOsGuess() { return osGuess; }
    public void setOsGuess(String osGuess) { this.osGuess = osGuess; }
    public Instant getFirstSeen() { return firstSeen; }
    public void setFirstSeen(Instant firstSeen) { this.firstSeen = firstSeen; }
    public Instant getLastSeen() { return lastSeen; }
    public void setLastSeen(Instant lastSeen) { this.lastSeen = lastSeen; }
    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }
    public String getRiskLevel() { return riskLevel; }
    public void setRiskLevel(String riskLevel) { this.riskLevel = riskLevel; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public JsonNode getFingerprintReasons() { return fingerprintReasons; }
    public void setFingerprintReasons(JsonNode fingerprintReasons) { this.fingerprintReasons = fingerprintReasons; }
    public JsonNode getSoftwareHints() { return softwareHints; }
    public void setSoftwareHints(JsonNode softwareHints) { this.softwareHints = softwareHints; }
}
