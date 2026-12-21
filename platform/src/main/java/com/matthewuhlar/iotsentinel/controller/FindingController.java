package com.matthewuhlar.iotsentinel.controller;

import com.matthewuhlar.iotsentinel.dto.ApiDtos.FindingDto;
import com.matthewuhlar.iotsentinel.dto.ApiDtos.UpdateFindingStatusRequest;
import com.matthewuhlar.iotsentinel.service.FindingService;
import jakarta.validation.Valid;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/findings")
public class FindingController {

    private final FindingService findingService;

    public FindingController(FindingService findingService) {
        this.findingService = findingService;
    }

    @GetMapping
    public Page<FindingDto> listFindings(
            @RequestParam(required = false) String severity,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) Long deviceId,
            @RequestParam(required = false) String createdBy,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size
    ) {
        int clampedSize = Math.max(1, Math.min(size, 100));
        return findingService.listFindings(
                severity,
                status,
                deviceId,
                createdBy,
                PageRequest.of(
                        Math.max(0, page),
                        clampedSize,
                        Sort.by(Sort.Direction.DESC, "points").and(Sort.by(Sort.Direction.DESC, "createdAt"))
                )
        );
    }

    @PatchMapping("/{id}/status")
    public FindingDto updateFindingStatus(
            @PathVariable Long id,
            @Valid @RequestBody UpdateFindingStatusRequest request,
            Authentication authentication
    ) {
        return findingService.updateStatus(id, request.status(), authentication.getName());
    }
}
