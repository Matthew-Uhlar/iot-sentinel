package com.matthewuhlar.iotsentinel.repository;

import com.matthewuhlar.iotsentinel.entity.DeviceEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;

import java.util.Optional;

public interface DeviceRepository extends JpaRepository<DeviceEntity, Long>, JpaSpecificationExecutor<DeviceEntity> {

    Optional<DeviceEntity> findByMac(String mac);

    Optional<DeviceEntity> findByIp(String ip);

    long countByRiskLevelIn(Iterable<String> riskLevels);

    long countByRiskLevel(String riskLevel);
}
