package com.matthewuhlar.iotsentinel.repository;

import com.matthewuhlar.iotsentinel.entity.ObservationEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface ObservationRepository extends JpaRepository<ObservationEntity, Long> {

    List<ObservationEntity> findTop20ByDeviceIdOrderByObservedAtDesc(Long deviceId);

    Optional<ObservationEntity> findTopByDeviceIdOrderByObservedAtDesc(Long deviceId);
}
