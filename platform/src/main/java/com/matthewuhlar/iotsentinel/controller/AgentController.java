package com.matthewuhlar.iotsentinel.controller;

import com.matthewuhlar.iotsentinel.ai.AiInvestigationService;
import com.matthewuhlar.iotsentinel.dto.ApiDtos.AgentBudgetDto;
import com.matthewuhlar.iotsentinel.dto.ApiDtos.AgentRunDto;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/agent")
public class AgentController {

    private final AiInvestigationService investigationService;

    public AgentController(AiInvestigationService investigationService) {
        this.investigationService = investigationService;
    }

    @PostMapping("/investigate/{deviceId}")
    public AgentRunDto investigateDevice(@PathVariable Long deviceId, Authentication authentication) {
        return investigationService.investigateDevice(deviceId, authentication.getName());
    }

    @PostMapping("/investigate-high-risk")
    public List<AgentRunDto> investigateHighRisk(
            @RequestParam(defaultValue = "20") int minRiskScore,
            Authentication authentication
    ) {
        return investigationService.investigateHighRiskDevices(minRiskScore, authentication.getName());
    }

    @GetMapping("/runs")
    public Page<AgentRunDto> listRuns(
            @RequestParam(required = false) Long deviceId,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size
    ) {
        int clampedSize = Math.max(1, Math.min(size, 100));
        return investigationService.listRuns(
                deviceId,
                PageRequest.of(Math.max(0, page), clampedSize, Sort.by(Sort.Direction.DESC, "startedAt"))
        );
    }

    @GetMapping("/budget")
    public AgentBudgetDto getBudget() {
        return investigationService.getBudgetStatus();
    }
}
