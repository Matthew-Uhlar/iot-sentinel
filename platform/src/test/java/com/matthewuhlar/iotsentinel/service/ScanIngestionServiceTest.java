package com.matthewuhlar.iotsentinel.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.matthewuhlar.iotsentinel.dto.ApiDtos.ScanIngestResponse;
import com.matthewuhlar.iotsentinel.dto.ScanUploadRequest;
import com.matthewuhlar.iotsentinel.dto.ScanUploadRequest.DevicePayload;
import com.matthewuhlar.iotsentinel.entity.ScanEntity;
import com.matthewuhlar.iotsentinel.repository.*;
import com.matthewuhlar.iotsentinel.security.SubnetGuardService;
import com.matthewuhlar.iotsentinel.security.SubnetViolationException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class ScanIngestionServiceTest {

    @Mock private ScanRepository scanRepository;
    @Mock private DeviceRepository deviceRepository;
    @Mock private ObservationRepository observationRepository;
    @Mock private FindingRepository findingRepository;
    @Mock private AlertRepository alertRepository;
    @Mock private AuditService auditService;
    @Mock private LiveEventService liveEventService;

    private ScanIngestionService ingestionService;

    @BeforeEach
    void setUp() {
        ingestionService = new ScanIngestionService(
                new SubnetGuardService("192.168.1.0/24"),
                scanRepository,
                deviceRepository,
                observationRepository,
                findingRepository,
                alertRepository,
                auditService,
                liveEventService,
                new ObjectMapper()
        );
    }

    @Test
    void refusesOutOfSubnetDeviceBeforeTouchingDatabase() {
        ScanUploadRequest request = new ScanUploadRequest(
                "1.0",
                "scan-bad-ip",
                "agent-1",
                "192.168.1.0/24",
                false,
                Instant.now().minusSeconds(5),
                Instant.now(),
                1,
                List.of(),
                List.of(new DevicePayload(
                        "8.8.8.8", "00:11:22:33:44:55", null, false, "unknown", 0.0,
                        List.of(), List.of(), 0, "low", List.of(), List.of(), List.of(), List.of(), List.of(), List.of()
                ))
        );

        assertThrows(SubnetViolationException.class, () -> ingestionService.ingest(request, "home-agent"));
        verifyNoInteractions(scanRepository, deviceRepository, observationRepository, findingRepository, alertRepository);
    }

    @Test
    void skipsDuplicateExternalScanIdIdempotently() {
        ScanEntity existing = new ScanEntity();
        existing.setExternalScanId("scan-dup-1");
        existing.setDeviceCount(3);
        existing.setIngestedAt(Instant.now());
        when(scanRepository.findByExternalScanId("scan-dup-1")).thenReturn(Optional.of(existing));

        ScanUploadRequest request = new ScanUploadRequest(
                "1.0",
                "scan-dup-1",
                "agent-1",
                "192.168.1.0/24",
                false,
                Instant.now().minusSeconds(5),
                Instant.now(),
                3,
                List.of(),
                List.of()
        );

        ScanIngestResponse response = ingestionService.ingest(request, "home-agent");
        assertTrue(response.duplicate());
        assertEquals("scan-dup-1", response.externalScanId());
        assertEquals(0, response.alertsCreated());
        verify(scanRepository, never()).save(any());
        verifyNoInteractions(liveEventService);
    }
}
