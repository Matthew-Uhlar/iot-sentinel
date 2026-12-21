package com.matthewuhlar.iotsentinel.controller;

import com.matthewuhlar.iotsentinel.dto.ApiDtos.AlertDto;
import com.matthewuhlar.iotsentinel.service.AlertService;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/alerts")
public class AlertController {

    private final AlertService alertService;

    public AlertController(AlertService alertService) {
        this.alertService = alertService;
    }

    @GetMapping
    public Page<AlertDto> listAlerts(
            @RequestParam(required = false) Boolean acknowledged,
            @RequestParam(required = false) String kind,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size
    ) {
        int clampedSize = Math.max(1, Math.min(size, 100));
        return alertService.listAlerts(
                acknowledged,
                kind,
                PageRequest.of(Math.max(0, page), clampedSize, Sort.by(Sort.Direction.DESC, "createdAt"))
        );
    }

    @PostMapping("/{id}/acknowledge")
    public AlertDto acknowledgeAlert(@PathVariable Long id, Authentication authentication) {
        return alertService.acknowledge(id, authentication.getName());
    }
}
