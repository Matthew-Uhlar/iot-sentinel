package com.matthewuhlar.iotsentinel.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.matthewuhlar.iotsentinel.dto.ApiDtos.*;
import com.matthewuhlar.iotsentinel.entity.*;
import com.matthewuhlar.iotsentinel.repository.*;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.NoSuchElementException;

@Service
public class DeviceQueryService {

    private final DeviceRepository deviceRepository;
    private final ObservationRepository observationRepository;
    private final FindingRepository findingRepository;
    private final AlertRepository alertRepository;
    private final ActionRepository actionRepository;
    private final AgentRunRepository agentRunRepository;
    private final AuditService auditService;

    public DeviceQueryService(
            DeviceRepository deviceRepository,
            ObservationRepository observationRepository,
            FindingRepository findingRepository,
            AlertRepository alertRepository,
            ActionRepository actionRepository,
            AgentRunRepository agentRunRepository,
            AuditService auditService
    ) {
        this.deviceRepository = deviceRepository;
        this.observationRepository = observationRepository;
        this.findingRepository = findingRepository;
        this.alertRepository = alertRepository;
        this.actionRepository = actionRepository;
        this.agentRunRepository = agentRunRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Page<DeviceSummaryDto> listDevices(
            String deviceType,
            String riskLevel,
            String status,
            String search,
            Pageable pageable
    ) {
        Specification<DeviceEntity> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            if (deviceType != null && !deviceType.isBlank()) {
                predicates.add(cb.equal(root.get("deviceType"), deviceType.trim().toLowerCase(Locale.ROOT)));
            }
            if (riskLevel != null && !riskLevel.isBlank()) {
                predicates.add(cb.equal(root.get("riskLevel"), riskLevel.trim().toLowerCase(Locale.ROOT)));
            }
            if (status != null && !status.isBlank()) {
                predicates.add(cb.equal(root.get("status"), status.trim().toLowerCase(Locale.ROOT)));
            }
            if (search != null && !search.isBlank()) {
                String pattern = "%" + search.trim().toLowerCase(Locale.ROOT) + "%";
                predicates.add(cb.or(
                        cb.like(cb.lower(root.get("ip")), pattern),
                        cb.like(cb.lower(cb.coalesce(root.get("hostname"), "")), pattern),
                        cb.like(cb.lower(cb.coalesce(root.get("vendor"), "")), pattern),
                        cb.like(cb.lower(cb.coalesce(root.get("mac"), "")), pattern)
                ));
            }
            return cb.and(predicates.toArray(new Predicate[0]));
        };

        return deviceRepository.findAll(spec, pageable).map(this::toSummaryDto);
    }

    @Transactional(readOnly = true)
    public DeviceDetailDto getDeviceDetail(Long deviceId) {
        DeviceEntity device = deviceRepository.findById(deviceId)
                .orElseThrow(() -> new NoSuchElementException("Device not found: " + deviceId));

        List<ObservationDto> observations = observationRepository
                .findTop20ByDeviceIdOrderByObservedAtDesc(deviceId)
                .stream()
                .map(this::toObservationDto)
                .toList();

        List<FindingDto> findings = findingRepository
                .findByDeviceIdOrderByPointsDescCreatedAtDesc(deviceId)
                .stream()
                .map(this::toFindingDto)
                .toList();

        List<AlertDto> alerts = alertRepository
                .findTop20ByDeviceIdOrderByCreatedAtDesc(deviceId)
                .stream()
                .map(this::toAlertDto)
                .toList();

        List<ActionDto> proposedActions = actionRepository
                .findTop20ByDeviceIdOrderByCreatedAtDesc(deviceId)
                .stream()
                .map(this::toActionDto)
                .toList();

        List<AgentRunDto> agentRuns = agentRunRepository
                .findTop10ByDeviceIdOrderByStartedAtDesc(deviceId)
                .stream()
                .map(this::toAgentRunDto)
                .toList();

        return new DeviceDetailDto(
                device.getId(),
                device.getMac(),
                device.getIp(),
                device.getHostname(),
                device.getVendor(),
                device.isMacRandomized(),
                device.getDeviceType(),
                device.getTypeConfidence(),
                device.getOsGuess(),
                device.getFirstSeen(),
                device.getLastSeen(),
                device.getRiskScore(),
                device.getRiskLevel(),
                device.getStatus(),
                device.getFingerprintReasons(),
                device.getSoftwareHints(),
                observations,
                findings,
                alerts,
                proposedActions,
                agentRuns
        );
    }

    @Transactional
    public DeviceSummaryDto updateStatus(Long deviceId, String newStatus, String actor) {
        DeviceEntity device = deviceRepository.findById(deviceId)
                .orElseThrow(() -> new NoSuchElementException("Device not found: " + deviceId));
        String previous = device.getStatus();
        device.setStatus(newStatus);
        device = deviceRepository.save(device);
        auditService.record(actor, "device_status_updated", Map.of(
                "deviceId", device.getId(),
                "ip", device.getIp(),
                "previousStatus", previous,
                "newStatus", newStatus
        ));
        return toSummaryDto(device);
    }

    private DeviceSummaryDto toSummaryDto(DeviceEntity device) {
        JsonNode latestPorts = observationRepository
                .findTopByDeviceIdOrderByObservedAtDesc(device.getId())
                .map(ObservationEntity::getOpenPorts)
                .orElseGet(() -> JsonNodeFactory.instance.arrayNode());

        long openFindingsCount = findingRepository
                .findByDeviceIdOrderByPointsDescCreatedAtDesc(device.getId())
                .stream()
                .filter(f -> "open".equals(f.getStatus()))
                .count();

        return new DeviceSummaryDto(
                device.getId(),
                device.getMac(),
                device.getIp(),
                device.getHostname(),
                device.getVendor(),
                device.isMacRandomized(),
                device.getDeviceType(),
                device.getTypeConfidence(),
                device.getFirstSeen(),
                device.getLastSeen(),
                device.getRiskScore(),
                device.getRiskLevel(),
                device.getStatus(),
                latestPorts,
                openFindingsCount
        );
    }

    private ObservationDto toObservationDto(ObservationEntity obs) {
        return new ObservationDto(
                obs.getId(),
                obs.getScan().getId(),
                obs.getObservedAt(),
                obs.getOpenPorts(),
                obs.getServices(),
                obs.getBanners()
        );
    }

    private FindingDto toFindingDto(FindingEntity f) {
        DeviceEntity d = f.getDevice();
        return new FindingDto(
                f.getId(),
                d.getId(),
                d.getIp(),
                d.getHostname(),
                f.getRuleId(),
                f.getType(),
                f.getSeverity(),
                f.getPoints(),
                f.getCveId(),
                f.getTitle(),
                f.getDetail(),
                f.getEvidence(),
                f.getRecommendation(),
                f.getCreatedBy(),
                f.getStatus(),
                f.getCreatedAt(),
                f.getUpdatedAt()
        );
    }

    private AlertDto toAlertDto(AlertEntity a) {
        DeviceEntity d = a.getDevice();
        return new AlertDto(
                a.getId(),
                d.getId(),
                d.getIp(),
                d.getHostname(),
                a.getKind(),
                a.getMessage(),
                a.getCreatedAt(),
                a.isAcknowledged(),
                a.getAcknowledgedAt(),
                a.getAcknowledgedBy()
        );
    }

    private ActionDto toActionDto(ActionEntity act) {
        DeviceEntity d = act.getDevice();
        return new ActionDto(
                act.getId(),
                d.getId(),
                d.getIp(),
                d.getHostname(),
                act.getKind(),
                act.getReason(),
                act.getRequestedBy(),
                act.getApprovedBy(),
                act.getStatus(),
                act.getResult(),
                act.getCreatedAt(),
                act.getUpdatedAt()
        );
    }

    private AgentRunDto toAgentRunDto(AgentRunEntity r) {
        DeviceEntity d = r.getDevice();
        return new AgentRunDto(
                r.getId(),
                d != null ? d.getId() : null,
                d != null ? d.getIp() : null,
                d != null ? d.getHostname() : null,
                r.getStartedAt(),
                r.getFinishedAt(),
                r.getSteps(),
                r.getToolCalls(),
                r.getTokens(),
                r.getOutcome()
        );
    }
}
