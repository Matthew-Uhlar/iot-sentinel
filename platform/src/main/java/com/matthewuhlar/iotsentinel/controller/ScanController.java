package com.matthewuhlar.iotsentinel.controller;

import com.matthewuhlar.iotsentinel.dto.ApiDtos.ScanIngestResponse;
import com.matthewuhlar.iotsentinel.dto.ApiDtos.ScanSummaryDto;
import com.matthewuhlar.iotsentinel.dto.ScanUploadRequest;
import com.matthewuhlar.iotsentinel.service.ScanIngestionService;
import com.matthewuhlar.iotsentinel.service.SummaryService;
import jakarta.validation.Valid;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/scans")
public class ScanController {

    private final ScanIngestionService scanIngestionService;
    private final SummaryService summaryService;

    public ScanController(ScanIngestionService scanIngestionService, SummaryService summaryService) {
        this.scanIngestionService = scanIngestionService;
        this.summaryService = summaryService;
    }

    @PostMapping
    public ResponseEntity<ScanIngestResponse> uploadScan(
            @Valid @RequestBody ScanUploadRequest request,
            Authentication authentication
    ) {
        String actor = authentication != null ? authentication.getName() : "home-agent";
        ScanIngestResponse response = scanIngestionService.ingest(request, actor);
        HttpStatus status = response.duplicate() ? HttpStatus.OK : HttpStatus.CREATED;
        return ResponseEntity.status(status).body(response);
    }

    @GetMapping
    public Page<ScanSummaryDto> listScans(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size
    ) {
        int clampedSize = Math.max(1, Math.min(size, 100));
        return summaryService.listScans(
                PageRequest.of(Math.max(0, page), clampedSize, Sort.by(Sort.Direction.DESC, "finishedAt"))
        );
    }
}
