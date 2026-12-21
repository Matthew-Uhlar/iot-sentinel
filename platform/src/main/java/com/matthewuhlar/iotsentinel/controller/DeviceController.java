package com.matthewuhlar.iotsentinel.controller;

import com.matthewuhlar.iotsentinel.dto.ApiDtos.DeviceDetailDto;
import com.matthewuhlar.iotsentinel.dto.ApiDtos.DeviceSummaryDto;
import com.matthewuhlar.iotsentinel.dto.ApiDtos.UpdateDeviceStatusRequest;
import com.matthewuhlar.iotsentinel.service.DeviceQueryService;
import jakarta.validation.Valid;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.Set;

@RestController
@RequestMapping("/api/devices")
public class DeviceController {

    private static final Set<String> ALLOWED_SORT_FIELDS = Set.of(
            "riskScore", "lastSeen", "firstSeen", "ip", "deviceType", "hostname"
    );

    private final DeviceQueryService deviceQueryService;

    public DeviceController(DeviceQueryService deviceQueryService) {
        this.deviceQueryService = deviceQueryService;
    }

    @GetMapping
    public Page<DeviceSummaryDto> listDevices(
            @RequestParam(required = false) String deviceType,
            @RequestParam(required = false) String riskLevel,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String search,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size,
            @RequestParam(defaultValue = "riskScore") String sortBy,
            @RequestParam(defaultValue = "desc") String sortDir
    ) {
        String safeSort = ALLOWED_SORT_FIELDS.contains(sortBy) ? sortBy : "riskScore";
        Sort.Direction dir = "asc".equalsIgnoreCase(sortDir) ? Sort.Direction.ASC : Sort.Direction.DESC;
        int clampedSize = Math.max(1, Math.min(size, 100));
        return deviceQueryService.listDevices(
                deviceType,
                riskLevel,
                status,
                search,
                PageRequest.of(Math.max(0, page), clampedSize, Sort.by(dir, safeSort))
        );
    }

    @GetMapping("/{id}")
    public DeviceDetailDto getDevice(@PathVariable Long id) {
        return deviceQueryService.getDeviceDetail(id);
    }

    @PatchMapping("/{id}/status")
    public DeviceSummaryDto updateDeviceStatus(
            @PathVariable Long id,
            @Valid @RequestBody UpdateDeviceStatusRequest request,
            Authentication authentication
    ) {
        return deviceQueryService.updateStatus(id, request.status(), authentication.getName());
    }
}
