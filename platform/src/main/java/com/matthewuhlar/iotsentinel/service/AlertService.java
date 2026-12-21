package com.matthewuhlar.iotsentinel.service;

import com.matthewuhlar.iotsentinel.dto.ApiDtos.AlertDto;
import com.matthewuhlar.iotsentinel.entity.AlertEntity;
import com.matthewuhlar.iotsentinel.entity.DeviceEntity;
import com.matthewuhlar.iotsentinel.repository.AlertRepository;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.NoSuchElementException;

@Service
public class AlertService {

    private final AlertRepository alertRepository;
    private final AuditService auditService;
    private final LiveEventService liveEventService;

    public AlertService(
            AlertRepository alertRepository,
            AuditService auditService,
            LiveEventService liveEventService
    ) {
        this.alertRepository = alertRepository;
        this.auditService = auditService;
        this.liveEventService = liveEventService;
    }

    @Transactional(readOnly = true)
    public Page<AlertDto> listAlerts(Boolean acknowledged, String kind, Pageable pageable) {
        Specification<AlertEntity> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            if (acknowledged != null) {
                predicates.add(cb.equal(root.get("acknowledged"), acknowledged));
            }
            if (kind != null && !kind.isBlank()) {
                predicates.add(cb.equal(root.get("kind"), kind.trim().toLowerCase(Locale.ROOT)));
            }
            return cb.and(predicates.toArray(new Predicate[0]));
        };
        return alertRepository.findAll(spec, pageable).map(this::toDto);
    }

    @Transactional
    public AlertDto acknowledge(Long alertId, String actor) {
        AlertEntity alert = alertRepository.findById(alertId)
                .orElseThrow(() -> new NoSuchElementException("Alert not found: " + alertId));
        if (!alert.isAcknowledged()) {
            alert.setAcknowledged(true);
            alert.setAcknowledgedAt(Instant.now());
            alert.setAcknowledgedBy(actor);
            alert = alertRepository.save(alert);

            auditService.record(actor, "alert_acknowledged", Map.of(
                    "alertId", alert.getId(),
                    "deviceId", alert.getDevice().getId(),
                    "kind", alert.getKind()
            ));
            liveEventService.publish("alert_acknowledged", Map.of("alertId", alert.getId()));
        }
        return toDto(alert);
    }

    private AlertDto toDto(AlertEntity a) {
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
}
