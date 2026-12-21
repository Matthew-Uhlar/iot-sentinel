package com.matthewuhlar.iotsentinel.repository;

import com.matthewuhlar.iotsentinel.entity.AlertEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;

import java.util.List;

public interface AlertRepository extends JpaRepository<AlertEntity, Long>, JpaSpecificationExecutor<AlertEntity> {

    List<AlertEntity> findTop20ByDeviceIdOrderByCreatedAtDesc(Long deviceId);

    long countByAcknowledgedFalse();
}
