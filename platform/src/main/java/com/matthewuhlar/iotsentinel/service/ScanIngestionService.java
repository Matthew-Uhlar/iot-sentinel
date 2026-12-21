package com.matthewuhlar.iotsentinel.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.matthewuhlar.iotsentinel.dto.ApiDtos.ScanIngestResponse;
import com.matthewuhlar.iotsentinel.dto.ScanUploadRequest;
import com.matthewuhlar.iotsentinel.dto.ScanUploadRequest.DevicePayload;
import com.matthewuhlar.iotsentinel.dto.ScanUploadRequest.FindingPayload;
import com.matthewuhlar.iotsentinel.dto.ScanUploadRequest.PortObservationPayload;
import com.matthewuhlar.iotsentinel.dto.ScanUploadRequest.UntrustedTextPayload;
import com.matthewuhlar.iotsentinel.entity.*;
import com.matthewuhlar.iotsentinel.repository.*;
import com.matthewuhlar.iotsentinel.security.SubnetGuardService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.*;

@Service
public class ScanIngestionService {

    private final SubnetGuardService subnetGuardService;
    private final ScanRepository scanRepository;
    private final DeviceRepository deviceRepository;
    private final ObservationRepository observationRepository;
    private final FindingRepository findingRepository;
    private final AlertRepository alertRepository;
    private final AuditService auditService;
    private final LiveEventService liveEventService;
    private final ObjectMapper objectMapper;

    public ScanIngestionService(
            SubnetGuardService subnetGuardService,
            ScanRepository scanRepository,
            DeviceRepository deviceRepository,
            ObservationRepository observationRepository,
            FindingRepository findingRepository,
            AlertRepository alertRepository,
            AuditService auditService,
            LiveEventService liveEventService,
            ObjectMapper objectMapper
    ) {
        this.subnetGuardService = subnetGuardService;
        this.scanRepository = scanRepository;
        this.deviceRepository = deviceRepository;
        this.observationRepository = observationRepository;
        this.findingRepository = findingRepository;
        this.alertRepository = alertRepository;
        this.auditService = auditService;
        this.liveEventService = liveEventService;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public ScanIngestResponse ingest(ScanUploadRequest request, String actor) {
        // Hard safety rule: platform enforces ALLOWED_SUBNET independently of the home agent.
        subnetGuardService.assertSubnetAllowed(request.allowedSubnet());
        List<DevicePayload> devicePayloads = request.devices() != null ? request.devices() : List.of();
        for (DevicePayload devicePayload : devicePayloads) {
            subnetGuardService.assertIpAllowed(devicePayload.ip());
        }

        // Idempotent processing: skip scans already recorded under external_scan_id.
        Optional<ScanEntity> existingScan = scanRepository.findByExternalScanId(request.scanId());
        if (existingScan.isPresent()) {
            ScanEntity found = existingScan.get();
            return new ScanIngestResponse(
                    found.getId(),
                    found.getExternalScanId(),
                    true,
                    found.getDeviceCount(),
                    0,
                    found.getIngestedAt()
            );
        }

        boolean hadPriorScans = scanRepository.count() > 0;
        Instant now = Instant.now();

        ScanEntity scan = new ScanEntity();
        scan.setExternalScanId(request.scanId());
        scan.setStartedAt(request.startedAt());
        scan.setFinishedAt(request.finishedAt());
        scan.setDeviceCount(devicePayloads.size());
        scan.setSourceAgent(request.agentId());
        scan.setAllowedSubnet(request.allowedSubnet());
        scan.setDemoMode(request.demoMode());
        scan.setWarnings(objectMapper.valueToTree(request.warnings() != null ? request.warnings() : List.of()));
        scan.setIngestedAt(now);
        scan = scanRepository.save(scan);

        int alertsCreated = 0;

        for (DevicePayload payload : devicePayloads) {
            String normalizedMac = normalizeMac(payload.mac());
            Optional<DeviceEntity> existingDevice = normalizedMac != null
                    ? deviceRepository.findByMac(normalizedMac)
                    : deviceRepository.findByIp(payload.ip());

            boolean isNewDevice = existingDevice.isEmpty();
            int previousRiskScore = existingDevice.map(DeviceEntity::getRiskScore).orElse(0);

            DeviceEntity device = existingDevice.orElseGet(DeviceEntity::new);
            if (isNewDevice) {
                device.setFirstSeen(request.finishedAt());
                device.setStatus("active");
            }
            if (normalizedMac != null) {
                device.setMac(normalizedMac);
            }
            device.setIp(payload.ip());
            String primaryHostname = extractPrimaryHostname(payload.hostnames());
            if (primaryHostname != null) {
                device.setHostname(primaryHostname);
            }
            if (payload.vendor() != null && !payload.vendor().isBlank()) {
                device.setVendor(payload.vendor());
            }
            device.setMacRandomized(payload.macRandomized());
            device.setDeviceType(payload.deviceType() != null && !payload.deviceType().isBlank()
                    ? payload.deviceType()
                    : "unknown");
            device.setTypeConfidence(payload.typeConfidence());
            device.setLastSeen(request.finishedAt());
            device.setRiskScore(payload.riskScore());
            device.setRiskLevel(payload.riskLevel() != null && !payload.riskLevel().isBlank()
                    ? payload.riskLevel()
                    : computeRiskLevel(payload.riskScore()));
            device.setFingerprintReasons(objectMapper.valueToTree(
                    payload.fingerprintReasons() != null ? payload.fingerprintReasons() : List.of()
            ));
            device.setSoftwareHints(objectMapper.valueToTree(
                    payload.softwareHints() != null ? payload.softwareHints() : List.of()
            ));
            device = deviceRepository.save(device);

            // Persist per-scan observation snapshot
            ObservationEntity observation = new ObservationEntity();
            observation.setDevice(device);
            observation.setScan(scan);
            observation.setObservedAt(request.finishedAt());
            observation.setOpenPorts(objectMapper.valueToTree(
                    payload.openPorts() != null ? payload.openPorts() : List.of()
            ));
            Map<String, Object> servicesMap = new LinkedHashMap<>();
            servicesMap.put("mdns", payload.mdnsServices() != null ? payload.mdnsServices() : List.of());
            servicesMap.put("ssdp", payload.ssdpInfo() != null ? payload.ssdpInfo() : List.of());
            servicesMap.put("discovery_sources", payload.discoverySources() != null ? payload.discoverySources() : List.of());
            observation.setServices(objectMapper.valueToTree(servicesMap));
            observation.setBanners(objectMapper.valueToTree(extractBanners(payload.openPorts())));
            observationRepository.save(observation);

            // Upsert rule-based findings so repeated scans do not create duplicate open rows
            List<FindingPayload> incomingFindings = payload.findings() != null ? payload.findings() : List.of();
            for (FindingPayload f : incomingFindings) {
                String creator = f.createdBy() != null && !f.createdBy().isBlank() ? f.createdBy() : "rule";
                Optional<FindingEntity> existingFinding = findingRepository
                        .findFirstByDeviceIdAndRuleIdAndCreatedByAndStatusNot(
                                device.getId(), f.ruleId(), creator, "resolved"
                        );
                FindingEntity entity = existingFinding.orElseGet(FindingEntity::new);
                if (existingFinding.isEmpty()) {
                    entity.setDevice(device);
                    entity.setRuleId(f.ruleId());
                    entity.setType(f.ruleId());
                    entity.setCreatedBy(creator);
                    entity.setStatus("open");
                    entity.setCreatedAt(now);
                }
                entity.setSeverity(f.severity());
                entity.setPoints(f.points());
                entity.setTitle(f.title());
                entity.setDetail(f.detail());
                entity.setEvidence(objectMapper.valueToTree(f.evidence() != null ? f.evidence() : Map.of()));
                entity.setRecommendation(f.recommendation());
                entity.setUpdatedAt(now);
                findingRepository.save(entity);
            }

            // Generate alerts for newly appeared devices (after initial baseline) and risk increases
            if (isNewDevice && hadPriorScans) {
                createAlert(device, "new_device",
                        "New device discovered on network: " + device.getIp()
                                + " (" + device.getDeviceType() + ")", now);
                alertsCreated++;
            } else if (!isNewDevice && device.getRiskScore() > previousRiskScore) {
                createAlert(device, "risk_change",
                        "Risk score increased for " + device.getIp()
                                + " from " + previousRiskScore + " to " + device.getRiskScore(), now);
                alertsCreated++;
            } else if (isNewDevice && device.getRiskScore() >= 45) {
                createAlert(device, "high_risk",
                        "High-risk device discovered: " + device.getIp()
                                + " (score " + device.getRiskScore() + ")", now);
                alertsCreated++;
            }
        }

        auditService.record(actor, "scan_ingested", Map.of(
                "scanId", scan.getId(),
                "externalScanId", scan.getExternalScanId(),
                "sourceAgent", scan.getSourceAgent(),
                "deviceCount", scan.getDeviceCount(),
                "alertsCreated", alertsCreated
        ));

        liveEventService.publish("scan_ingested", Map.of(
                "scanId", scan.getId(),
                "externalScanId", scan.getExternalScanId(),
                "deviceCount", scan.getDeviceCount(),
                "alertsCreated", alertsCreated,
                "ingestedAt", now.toString()
        ));

        return new ScanIngestResponse(
                scan.getId(),
                scan.getExternalScanId(),
                false,
                scan.getDeviceCount(),
                alertsCreated,
                now
        );
    }

    private void createAlert(DeviceEntity device, String kind, String message, Instant now) {
        AlertEntity alert = new AlertEntity();
        alert.setDevice(device);
        alert.setKind(kind);
        alert.setMessage(message);
        alert.setCreatedAt(now);
        alert.setAcknowledged(false);
        alertRepository.save(alert);
    }

    private static String normalizeMac(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        return raw.trim().replace("-", ":").toUpperCase(Locale.ROOT);
    }

    private static String extractPrimaryHostname(List<UntrustedTextPayload> hostnames) {
        if (hostnames == null || hostnames.isEmpty()) {
            return null;
        }
        String value = hostnames.get(0).value();
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.length() > 255 ? value.substring(0, 255) : value;
    }

    private static List<Map<String, Object>> extractBanners(List<PortObservationPayload> ports) {
        if (ports == null || ports.isEmpty()) {
            return List.of();
        }
        List<Map<String, Object>> banners = new ArrayList<>();
        for (PortObservationPayload port : ports) {
            if (port.banner() != null) {
                banners.add(Map.of(
                        "port", port.port(),
                        "kind", "banner",
                        "value", port.banner().value(),
                        "source", port.banner().source(),
                        "untrusted", true
                ));
            }
            if (port.httpTitle() != null) {
                banners.add(Map.of(
                        "port", port.port(),
                        "kind", "http_title",
                        "value", port.httpTitle().value(),
                        "source", port.httpTitle().source(),
                        "untrusted", true
                ));
            }
        }
        return banners;
    }

    private static String computeRiskLevel(int score) {
        if (score >= 70) return "critical";
        if (score >= 45) return "high";
        if (score >= 20) return "medium";
        return "low";
    }
}
