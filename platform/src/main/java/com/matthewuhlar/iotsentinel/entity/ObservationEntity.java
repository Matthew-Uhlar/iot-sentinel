package com.matthewuhlar.iotsentinel.entity;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;

@Entity
@Table(name = "observation")
public class ObservationEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "device_id", nullable = false)
    private DeviceEntity device;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "scan_id", nullable = false)
    private ScanEntity scan;

    @Column(name = "observed_at", nullable = false)
    private Instant observedAt = Instant.now();

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "open_ports", nullable = false, columnDefinition = "jsonb")
    private JsonNode openPorts;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(nullable = false, columnDefinition = "jsonb")
    private JsonNode services;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(nullable = false, columnDefinition = "jsonb")
    private JsonNode banners;

    public Long getId() { return id; }
    public DeviceEntity getDevice() { return device; }
    public void setDevice(DeviceEntity device) { this.device = device; }
    public ScanEntity getScan() { return scan; }
    public void setScan(ScanEntity scan) { this.scan = scan; }
    public Instant getObservedAt() { return observedAt; }
    public void setObservedAt(Instant observedAt) { this.observedAt = observedAt; }
    public JsonNode getOpenPorts() { return openPorts; }
    public void setOpenPorts(JsonNode openPorts) { this.openPorts = openPorts; }
    public JsonNode getServices() { return services; }
    public void setServices(JsonNode services) { this.services = services; }
    public JsonNode getBanners() { return banners; }
    public void setBanners(JsonNode banners) { this.banners = banners; }
}
