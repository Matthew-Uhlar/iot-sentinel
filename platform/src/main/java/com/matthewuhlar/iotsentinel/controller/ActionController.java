package com.matthewuhlar.iotsentinel.controller;

import com.matthewuhlar.iotsentinel.dto.ApiDtos.ActionDecisionRequest;
import com.matthewuhlar.iotsentinel.dto.ApiDtos.ActionDto;
import com.matthewuhlar.iotsentinel.dto.ApiDtos.ActionResultRequest;
import com.matthewuhlar.iotsentinel.dto.ApiDtos.ProposeActionRequest;
import com.matthewuhlar.iotsentinel.service.ActionService;
import jakarta.validation.Valid;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/actions")
public class ActionController {

    private final ActionService actionService;

    public ActionController(ActionService actionService) {
        this.actionService = actionService;
    }

    @GetMapping
    public Page<ActionDto> listActions(
            @RequestParam(required = false) String status,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size
    ) {
        Pageable pageable = PageRequest.of(Math.max(0, page), Math.min(100, Math.max(1, size)));
        return actionService.listActions(status, pageable);
    }

    @PostMapping
    public ResponseEntity<ActionDto> proposeAction(
            @Valid @RequestBody ProposeActionRequest request,
            Authentication auth
    ) {
        ActionDto created = actionService.proposeAction(request, actorName(auth));
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @PostMapping("/{id}/approve")
    public ActionDto approveAction(
            @PathVariable Long id,
            @Valid @RequestBody(required = false) ActionDecisionRequest request,
            Authentication auth
    ) {
        return actionService.approveAction(id, request != null ? request.note() : null, actorName(auth));
    }

    @PostMapping("/{id}/reject")
    public ActionDto rejectAction(
            @PathVariable Long id,
            @Valid @RequestBody(required = false) ActionDecisionRequest request,
            Authentication auth
    ) {
        return actionService.rejectAction(id, request != null ? request.note() : null, actorName(auth));
    }

    @PostMapping("/{id}/undo")
    public ActionDto undoAction(
            @PathVariable Long id,
            @Valid @RequestBody(required = false) ActionDecisionRequest request,
            Authentication auth
    ) {
        return actionService.undoAction(id, request != null ? request.note() : null, actorName(auth));
    }

    @PostMapping("/{id}/result")
    public ActionDto reportResult(
            @PathVariable Long id,
            @Valid @RequestBody ActionResultRequest request,
            Authentication auth
    ) {
        return actionService.recordExecutionResult(id, request, actorName(auth));
    }

    private String actorName(Authentication auth) {
        return auth != null && auth.getName() != null ? auth.getName() : "unknown";
    }
}
