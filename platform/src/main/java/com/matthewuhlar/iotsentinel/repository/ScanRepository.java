package com.matthewuhlar.iotsentinel.repository;

import com.matthewuhlar.iotsentinel.entity.ScanEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface ScanRepository extends JpaRepository<ScanEntity, Long> {

    Optional<ScanEntity> findByExternalScanId(String externalScanId);

    Optional<ScanEntity> findTopByOrderByFinishedAtDesc();
}
