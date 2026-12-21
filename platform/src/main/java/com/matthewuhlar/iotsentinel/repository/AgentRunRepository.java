package com.matthewuhlar.iotsentinel.repository;

import com.matthewuhlar.iotsentinel.entity.AgentRunEntity;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;

public interface AgentRunRepository extends JpaRepository<AgentRunEntity, Long> {

    List<AgentRunEntity> findTop10ByDeviceIdOrderByStartedAtDesc(Long deviceId);

    Page<AgentRunEntity> findByDeviceIdOrderByStartedAtDesc(Long deviceId, Pageable pageable);

    @Query("SELECT COALESCE(SUM(r.tokens), 0) FROM AgentRunEntity r WHERE r.startedAt >= :since")
    long sumTokensSince(@Param("since") Instant since);
}
