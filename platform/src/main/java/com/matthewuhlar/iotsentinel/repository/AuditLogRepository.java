package com.matthewuhlar.iotsentinel.repository;

import com.matthewuhlar.iotsentinel.entity.AuditLogEntity;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AuditLogRepository extends JpaRepository<AuditLogEntity, Long> {
}
