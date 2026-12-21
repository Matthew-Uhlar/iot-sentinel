package com.matthewuhlar.iotsentinel.service;

import com.matthewuhlar.iotsentinel.dto.ApiDtos.DashboardSummaryDto;
import com.matthewuhlar.iotsentinel.dto.ApiDtos.ScanSummaryDto;
import com.matthewuhlar.iotsentinel.entity.DeviceEntity;
import com.matthewuhlar.iotsentinel.entity.ScanEntity;
import com.matthewuhlar.iotsentinel.repository.ActionRepository;
import com.matthewuhlar.iotsentinel.repository.AlertRepository;
import com.matthewuhlar.iotsentinel.repository.DeviceRepository;
import com.matthewuhlar.iotsentinel.repository.FindingRepository;
import com.matthewuhlar.iotsentinel.repository.ScanRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;

@Service
public class SummaryService {

    private final DeviceRepository deviceRepository;
    private final FindingRepository findingRepository;
    private final AlertRepository alertRepository;
    private final ActionRepository actionRepository;
    private final ScanRepository scanRepository;

    public SummaryService(
            DeviceRepository deviceRepository,
            FindingRepository findingRepository,
            AlertRepository alertRepository,
            ActionRepository actionRepository,
            ScanRepository scanRepository
    ) {
        this.deviceRepository = deviceRepository;
        this.findingRepository = findingRepository;
        this.alertRepository = alertRepository;
        this.actionRepository = actionRepository;
        this.scanRepository = scanRepository;
    }

    @Transactional(readOnly = true)
    public DashboardSummaryDto getSummary() {
        long totalDevices = deviceRepository.count();
        long highOrCritical = deviceRepository.countByRiskLevelIn(List.of("high", "critical"));
        long medium = deviceRepository.countByRiskLevel("medium");
        long low = deviceRepository.countByRiskLevel("low");
        long openFindings = findingRepository.countByStatus("open");
        long unacknowledgedAlerts = alertRepository.countByAcknowledgedFalse();
        long pendingActions = actionRepository.countByStatus("pending");

        ScanSummaryDto latestScan = scanRepository.findTopByOrderByFinishedAtDesc()
                .map(this::toScanSummary)
                .orElse(null);

        Map<String, Long> byType = deviceRepository.findAll().stream()
                .collect(Collectors.groupingBy(
                        DeviceEntity::getDeviceType,
                        TreeMap::new,
                        Collectors.counting()
                ));

        return new DashboardSummaryDto(
                totalDevices,
                highOrCritical,
                medium,
                low,
                openFindings,
                unacknowledgedAlerts,
                pendingActions,
                latestScan,
                byType
        );
    }

    @Transactional(readOnly = true)
    public Page<ScanSummaryDto> listScans(Pageable pageable) {
        return scanRepository.findAll(pageable).map(this::toScanSummary);
    }

    private ScanSummaryDto toScanSummary(ScanEntity scan) {
        return new ScanSummaryDto(
                scan.getId(),
                scan.getExternalScanId(),
                scan.getStartedAt(),
                scan.getFinishedAt(),
                scan.getDeviceCount(),
                scan.getSourceAgent(),
                scan.getAllowedSubnet(),
                scan.isDemoMode(),
                scan.getWarnings(),
                scan.getIngestedAt()
        );
    }
}
