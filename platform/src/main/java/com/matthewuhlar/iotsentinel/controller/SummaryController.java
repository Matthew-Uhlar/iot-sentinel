package com.matthewuhlar.iotsentinel.controller;

import com.matthewuhlar.iotsentinel.dto.ApiDtos.DashboardSummaryDto;
import com.matthewuhlar.iotsentinel.service.LiveEventService;
import com.matthewuhlar.iotsentinel.service.SummaryService;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.time.Instant;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class SummaryController {

    private final SummaryService summaryService;
    private final LiveEventService liveEventService;

    public SummaryController(SummaryService summaryService, LiveEventService liveEventService) {
        this.summaryService = summaryService;
        this.liveEventService = liveEventService;
    }

    @GetMapping("/health")
    public Map<String, Object> health() {
        return Map.of("status", "ok", "service", "iot-sentinel-platform", "timestamp", Instant.now().toString());
    }

    @GetMapping("/summary")
    public DashboardSummaryDto summary() {
        return summaryService.getSummary();
    }

    @GetMapping(value = "/events/stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter streamEvents() {
        return liveEventService.subscribe();
    }
}
