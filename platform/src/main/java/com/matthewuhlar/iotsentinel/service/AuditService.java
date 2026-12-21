package com.matthewuhlar.iotsentinel.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.matthewuhlar.iotsentinel.entity.AuditLogEntity;
import com.matthewuhlar.iotsentinel.repository.AuditLogRepository;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Map;

@Service
public class AuditService {

    private final AuditLogRepository auditLogRepository;
    private final ObjectMapper objectMapper;

    public AuditService(AuditLogRepository auditLogRepository, ObjectMapper objectMapper) {
        this.auditLogRepository = auditLogRepository;
        this.objectMapper = objectMapper;
    }

    public void record(String actor, String event, Map<String, Object> details) {
        AuditLogEntity entry = new AuditLogEntity();
        entry.setActor(actor != null ? actor : "system");
        entry.setEvent(event);
        entry.setDetails(objectMapper.valueToTree(details != null ? details : Map.of()));
        entry.setAt(Instant.now());
        auditLogRepository.save(entry);
    }
}
