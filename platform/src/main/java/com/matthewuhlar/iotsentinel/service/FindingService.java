package com.matthewuhlar.iotsentinel.service;

import com.matthewuhlar.iotsentinel.dto.ApiDtos.FindingDto;
import com.matthewuhlar.iotsentinel.entity.DeviceEntity;
import com.matthewuhlar.iotsentinel.entity.FindingEntity;
import com.matthewuhlar.iotsentinel.repository.FindingRepository;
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
public class FindingService {

    private final FindingRepository findingRepository;
    private final AuditService auditService;

    public FindingService(FindingRepository findingRepository, AuditService auditService) {
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Page<FindingDto> listFindings(
            String severity,
            String status,
            Long deviceId,
            String createdBy,
            Pageable pageable
    ) {
        Specification<FindingEntity> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            if (severity != null && !severity.isBlank()) {
                predicates.add(cb.equal(root.get("severity"), severity.trim().toLowerCase(Locale.ROOT)));
            }
            if (status != null && !status.isBlank()) {
                predicates.add(cb.equal(root.get("status"), status.trim().toLowerCase(Locale.ROOT)));
            }
            if (deviceId != null) {
                predicates.add(cb.equal(root.get("device").get("id"), deviceId));
            }
            if (createdBy != null && !createdBy.isBlank()) {
                predicates.add(cb.equal(root.get("createdBy"), createdBy.trim().toLowerCase(Locale.ROOT)));
            }
            return cb.and(predicates.toArray(new Predicate[0]));
        };

        return findingRepository.findAll(spec, pageable).map(this::toDto);
    }

    @Transactional
    public FindingDto updateStatus(Long findingId, String newStatus, String actor) {
        FindingEntity finding = findingRepository.findById(findingId)
                .orElseThrow(() -> new NoSuchElementException("Finding not found: " + findingId));
        String previous = finding.getStatus();
        finding.setStatus(newStatus);
        finding.setUpdatedAt(Instant.now());
        finding = findingRepository.save(finding);

        auditService.record(actor, "finding_status_updated", Map.of(
                "findingId", finding.getId(),
                "deviceId", finding.getDevice().getId(),
                "previousStatus", previous,
                "newStatus", newStatus
        ));
        return toDto(finding);
    }

    private FindingDto toDto(FindingEntity f) {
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
}
