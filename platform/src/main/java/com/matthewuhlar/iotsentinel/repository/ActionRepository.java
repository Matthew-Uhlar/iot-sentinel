package com.matthewuhlar.iotsentinel.repository;

import com.matthewuhlar.iotsentinel.entity.ActionEntity;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface ActionRepository extends JpaRepository<ActionEntity, Long> {

    List<ActionEntity> findTop20ByDeviceIdOrderByCreatedAtDesc(Long deviceId);

    Optional<ActionEntity> findFirstByDeviceIdAndKindAndStatus(Long deviceId, String kind, String status);

    Page<ActionEntity> findByStatusOrderByCreatedAtDesc(String status, Pageable pageable);

    Page<ActionEntity> findAllByOrderByCreatedAtDesc(Pageable pageable);

    long countByStatus(String status);
}
