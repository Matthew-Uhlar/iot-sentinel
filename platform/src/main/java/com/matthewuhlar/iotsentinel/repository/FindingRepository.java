package com.matthewuhlar.iotsentinel.repository;

import com.matthewuhlar.iotsentinel.entity.FindingEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;

import java.util.List;
import java.util.Optional;

public interface FindingRepository extends JpaRepository<FindingEntity, Long>, JpaSpecificationExecutor<FindingEntity> {

    List<FindingEntity> findByDeviceIdOrderByPointsDescCreatedAtDesc(Long deviceId);

    Optional<FindingEntity> findFirstByDeviceIdAndRuleIdAndCreatedByAndStatusNot(
            Long deviceId,
            String ruleId,
            String createdBy,
            String excludedStatus
    );

    long countByStatus(String status);
}
