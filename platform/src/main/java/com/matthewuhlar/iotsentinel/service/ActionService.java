package com.matthewuhlar.iotsentinel.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.matthewuhlar.iotsentinel.dto.ApiDtos.ActionDto;
import com.matthewuhlar.iotsentinel.dto.ApiDtos.ActionResultRequest;
import com.matthewuhlar.iotsentinel.dto.ApiDtos.ProposeActionRequest;
import com.matthewuhlar.iotsentinel.entity.ActionEntity;
import com.matthewuhlar.iotsentinel.entity.DeviceEntity;
import com.matthewuhlar.iotsentinel.entity.ScanEntity;
import com.matthewuhlar.iotsentinel.messaging.ServiceBusCommandPublisher;
import com.matthewuhlar.iotsentinel.repository.ActionRepository;
import com.matthewuhlar.iotsentinel.repository.DeviceRepository;
import com.matthewuhlar.iotsentinel.repository.FindingRepository;
import com.matthewuhlar.iotsentinel.repository.ScanRepository;
import com.matthewuhlar.iotsentinel.security.SubnetGuardService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.UUID;

/**
 * Enforces the human-in-the-loop lifecycle for network actions:
 *   pending -> approved/dispatched/completed -> reverted (one-click undo)
 *   pending -> rejected
 *
 * Hard safety rules enforced here:
 * - Every target device IP is re-checked against ALLOWED_SUBNET before execution or undo.
 * - Only human ADMIN users can approve, reject or undo an action.
 * - Demo Mode (or local deployments without Service Bus) runs a deterministic simulated
 *   enforcer and never attempts real LAN changes.
 * - Every state transition is written to the immutable audit_log table.
 */
@Service
public class ActionService {

    private final ActionRepository actionRepository;
    private final DeviceRepository deviceRepository;
    private final FindingRepository findingRepository;
    private final ScanRepository scanRepository;
    private final SubnetGuardService subnetGuard;
    private final AuditService auditService;
    private final LiveEventService liveEventService;
    private final ObjectMapper objectMapper;
    private final ObjectProvider<ServiceBusCommandPublisher> commandPublisherProvider;

    public ActionService(
            ActionRepository actionRepository,
            DeviceRepository deviceRepository,
            FindingRepository findingRepository,
            ScanRepository scanRepository,
            SubnetGuardService subnetGuard,
            AuditService auditService,
            LiveEventService liveEventService,
            ObjectMapper objectMapper,
            ObjectProvider<ServiceBusCommandPublisher> commandPublisherProvider
    ) {
        this.actionRepository = actionRepository;
        this.deviceRepository = deviceRepository;
        this.findingRepository = findingRepository;
        this.scanRepository = scanRepository;
        this.subnetGuard = subnetGuard;
        this.auditService = auditService;
        this.liveEventService = liveEventService;
        this.objectMapper = objectMapper;
        this.commandPublisherProvider = commandPublisherProvider;
    }

    @Transactional(readOnly = true)
    public Page<ActionDto> listActions(String status, Pageable pageable) {
        Page<ActionEntity> page = (status != null && !status.isBlank())
                ? actionRepository.findByStatusOrderByCreatedAtDesc(status.trim().toLowerCase(Locale.ROOT), pageable)
                : actionRepository.findAllByOrderByCreatedAtDesc(pageable);
        return page.map(this::toDto);
    }

    @Transactional
    public ActionDto proposeAction(ProposeActionRequest request, String actor) {
        DeviceEntity device = deviceRepository.findById(request.deviceId())
                .orElseThrow(() -> new NoSuchElementException("Device not found: " + request.deviceId()));
        subnetGuard.assertIpAllowed(device.getIp());

        String kind = request.kind().trim().toLowerCase(Locale.ROOT);
        Optional<ActionEntity> existing = actionRepository
                .findFirstByDeviceIdAndKindAndStatus(device.getId(), kind, "pending");

        Instant now = Instant.now();
        ActionEntity action = existing.orElseGet(ActionEntity::new);
        if (existing.isEmpty()) {
            action.setDevice(device);
            action.setKind(kind);
            action.setRequestedBy(actor);
            action.setStatus("pending");
            action.setCreatedAt(now);
        }
        action.setReason(request.reason().trim());
        action.setResult(objectMapper.valueToTree(Map.of(
                "awaiting_human_approval", true,
                "proposed_at", now.toString()
        )));
        action.setUpdatedAt(now);
        action = actionRepository.save(action);

        auditService.record(actor, "action_proposed", Map.of(
                "actionId", action.getId(),
                "deviceId", device.getId(),
                "ip", device.getIp(),
                "kind", kind
        ));
        broadcastActionEvent(action);
        return toDto(action);
    }

    @Transactional
    public ActionDto approveAction(Long actionId, String note, String actor) {
        ActionEntity action = findAction(actionId);
        if (!"pending".equals(action.getStatus())) {
            throw new IllegalStateException(
                    "Only pending actions can be approved (current status: " + action.getStatus() + ")."
            );
        }

        DeviceEntity device = action.getDevice();
        subnetGuard.assertIpAllowed(device.getIp());

        Instant now = Instant.now();
        String commandId = "cmd-apply-" + action.getId() + "-" + UUID.randomUUID().toString().substring(0, 8);
        action.setApprovedBy(actor);
        action.setUpdatedAt(now);

        Map<String, Object> resultMap = new LinkedHashMap<>();
        resultMap.put("commandId", commandId);
        resultMap.put("approvedBy", actor);
        resultMap.put("approvedAt", now.toString());
        if (note != null && !note.isBlank()) {
            resultMap.put("approvalNote", note.trim());
        }

        ServiceBusCommandPublisher publisher = commandPublisherProvider.getIfAvailable();
        boolean simulated = isDemoModeActive() || publisher == null;

        if (simulated) {
            action.setStatus("completed");
            boolean isolatesDevice = isIsolationKind(action.getKind());
            if (isolatesDevice) {
                device.setStatus("isolated");
                deviceRepository.save(device);
            }
            resultMap.put("mode", "simulated");
            resultMap.put("enforcer", "simulated");
            resultMap.put("reversible", true);
            resultMap.put("executedAt", now.toString());
            resultMap.put("summary", isolatesDevice
                    ? "Simulated isolation applied for " + deviceLabel(device) + ". Click Undo at any time to restore."
                    : "Simulated monitoring policy applied for " + deviceLabel(device) + ".");
            action.setResult(objectMapper.valueToTree(resultMap));
            action = actionRepository.save(action);

            auditService.record(actor, "action_approved_and_simulated", Map.of(
                    "actionId", action.getId(),
                    "deviceId", device.getId(),
                    "ip", device.getIp(),
                    "kind", action.getKind(),
                    "commandId", commandId
            ));
        } else {
            Map<String, Object> commandPayload = buildCommandPayload(commandId, "apply", action, device, actor);
            publisher.publishCommand(commandId, commandPayload);

            action.setStatus("dispatched");
            resultMap.put("mode", "servicebus");
            resultMap.put("enforcer", "home-agent");
            resultMap.put("reversible", true);
            resultMap.put("dispatchedAt", now.toString());
            resultMap.put("summary", "Approved command dispatched to home agent via Azure Service Bus commands queue.");
            action.setResult(objectMapper.valueToTree(resultMap));
            action = actionRepository.save(action);

            auditService.record(actor, "action_approved_and_dispatched", Map.of(
                    "actionId", action.getId(),
                    "deviceId", device.getId(),
                    "ip", device.getIp(),
                    "kind", action.getKind(),
                    "commandId", commandId
            ));
        }

        broadcastActionEvent(action);
        return toDto(action);
    }

    @Transactional
    public ActionDto rejectAction(Long actionId, String note, String actor) {
        ActionEntity action = findAction(actionId);
        if (!"pending".equals(action.getStatus())) {
            throw new IllegalStateException(
                    "Only pending actions can be rejected (current status: " + action.getStatus() + ")."
            );
        }

        Instant now = Instant.now();
        action.setApprovedBy(actor);
        action.setStatus("rejected");
        action.setUpdatedAt(now);

        Map<String, Object> resultMap = new LinkedHashMap<>();
        resultMap.put("rejectedBy", actor);
        resultMap.put("rejectedAt", now.toString());
        resultMap.put("summary", (note != null && !note.isBlank())
                ? "Rejected by " + actor + ": " + note.trim()
                : "Rejected by " + actor + ". No network change was made.");
        action.setResult(objectMapper.valueToTree(resultMap));
        action = actionRepository.save(action);

        auditService.record(actor, "action_rejected", Map.of(
                "actionId", action.getId(),
                "deviceId", action.getDevice().getId(),
                "kind", action.getKind()
        ));
        broadcastActionEvent(action);
        return toDto(action);
    }

    @Transactional
    public ActionDto undoAction(Long actionId, String note, String actor) {
        ActionEntity action = findAction(actionId);
        if (!"completed".equals(action.getStatus()) && !"dispatched".equals(action.getStatus())) {
            throw new IllegalStateException(
                    "Only completed or dispatched actions can be undone (current status: " + action.getStatus() + ")."
            );
        }

        DeviceEntity device = action.getDevice();
        subnetGuard.assertIpAllowed(device.getIp());

        Instant now = Instant.now();
        String commandId = "cmd-undo-" + action.getId() + "-" + UUID.randomUUID().toString().substring(0, 8);
        Map<String, Object> resultMap = mutableResultMap(action);
        resultMap.put("undoCommandId", commandId);
        resultMap.put("revertedBy", actor);
        resultMap.put("undoRequestedAt", now.toString());
        if (note != null && !note.isBlank()) {
            resultMap.put("undoNote", note.trim());
        }

        ServiceBusCommandPublisher publisher = commandPublisherProvider.getIfAvailable();
        boolean simulated = isDemoModeActive() || publisher == null || "simulated".equals(resultMap.get("mode"));

        if (simulated) {
            String restoredStatus = restoreDeviceStatus(device);
            action.setStatus("reverted");
            resultMap.put("revertedAt", now.toString());
            resultMap.put("restoredDeviceStatus", restoredStatus);
            resultMap.put("summary", "Isolation reverted for " + deviceLabel(device)
                    + " (device restored to " + restoredStatus + ").");
            action.setResult(objectMapper.valueToTree(resultMap));
            action.setUpdatedAt(now);
            action = actionRepository.save(action);

            auditService.record(actor, "action_reverted", Map.of(
                    "actionId", action.getId(),
                    "deviceId", device.getId(),
                    "ip", device.getIp(),
                    "restoredStatus", restoredStatus
            ));
        } else {
            Map<String, Object> commandPayload = buildCommandPayload(commandId, "undo", action, device, actor);
            publisher.publishCommand(commandId, commandPayload);

            action.setStatus("undo_dispatched");
            resultMap.put("summary", "Undo command dispatched to home agent via Azure Service Bus commands queue.");
            action.setResult(objectMapper.valueToTree(resultMap));
            action.setUpdatedAt(now);
            action = actionRepository.save(action);

            auditService.record(actor, "action_undo_dispatched", Map.of(
                    "actionId", action.getId(),
                    "deviceId", device.getId(),
                    "ip", device.getIp(),
                    "commandId", commandId
            ));
        }

        broadcastActionEvent(action);
        return toDto(action);
    }

    @Transactional
    public ActionDto recordExecutionResult(Long actionId, ActionResultRequest request, String actor) {
        ActionEntity action = findAction(actionId);
        DeviceEntity device = action.getDevice();
        Instant now = Instant.now();

        Map<String, Object> resultMap = mutableResultMap(action);
        resultMap.put("enforcer", request.enforcer());
        resultMap.put("reportedBy", actor);
        resultMap.put("reportedAt", now.toString());
        resultMap.put("summary", request.summary());
        if (request.details() != null && !request.details().isEmpty()) {
            resultMap.put("enforcerDetails", request.details());
        }

        if ("apply".equals(request.operation())) {
            if (request.success()) {
                action.setStatus("completed");
                if (isIsolationKind(action.getKind())) {
                    device.setStatus("isolated");
                    deviceRepository.save(device);
                }
            } else {
                action.setStatus("failed");
            }
        } else {
            if (request.success()) {
                String restoredStatus = restoreDeviceStatus(device);
                action.setStatus("reverted");
                resultMap.put("revertedAt", now.toString());
                resultMap.put("restoredDeviceStatus", restoredStatus);
            } else {
                action.setStatus("undo_failed");
            }
        }

        action.setResult(objectMapper.valueToTree(resultMap));
        action.setUpdatedAt(now);
        action = actionRepository.save(action);

        auditService.record(actor, "action_result_reported", Map.of(
                "actionId", action.getId(),
                "deviceId", device.getId(),
                "operation", request.operation(),
                "success", request.success(),
                "enforcer", request.enforcer(),
                "status", action.getStatus()
        ));
        broadcastActionEvent(action);
        return toDto(action);
    }

    private ActionEntity findAction(Long actionId) {
        return actionRepository.findById(actionId)
                .orElseThrow(() -> new NoSuchElementException("Action not found: " + actionId));
    }

    private boolean isDemoModeActive() {
        return scanRepository.findTopByOrderByFinishedAtDesc()
                .map(ScanEntity::isDemoMode)
                .orElse(false);
    }

    private boolean isIsolationKind(String kind) {
        return "isolate".equals(kind) || "block".equals(kind);
    }

    private String restoreDeviceStatus(DeviceEntity device) {
        boolean hasOpenFindings = findingRepository
                .findByDeviceIdOrderByPointsDescCreatedAtDesc(device.getId())
                .stream()
                .anyMatch(f -> "open".equals(f.getStatus()));
        String nextStatus = hasOpenFindings ? "flagged" : "active";
        device.setStatus(nextStatus);
        deviceRepository.save(device);
        return nextStatus;
    }

    private Map<String, Object> buildCommandPayload(
            String commandId,
            String operation,
            ActionEntity action,
            DeviceEntity device,
            String actor
    ) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("command_id", commandId);
        payload.put("action_id", action.getId());
        payload.put("operation", operation);
        payload.put("kind", action.getKind());
        payload.put("device_id", device.getId());
        payload.put("ip", device.getIp());
        payload.put("mac", device.getMac() != null ? device.getMac() : "");
        payload.put("hostname", device.getHostname() != null ? device.getHostname() : "");
        payload.put("approved_by", actor);
        payload.put("reason", action.getReason());
        payload.put("issued_at", Instant.now().toString());
        return payload;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> mutableResultMap(ActionEntity action) {
        if (action.getResult() == null || !action.getResult().isObject()) {
            return new LinkedHashMap<>();
        }
        return new LinkedHashMap<>(objectMapper.convertValue(action.getResult(), Map.class));
    }

    private String deviceLabel(DeviceEntity device) {
        if (device.getHostname() != null && !device.getHostname().isBlank()) {
            return device.getHostname() + " (" + device.getIp() + ")";
        }
        return device.getIp();
    }

    private void broadcastActionEvent(ActionEntity action) {
        Map<String, Object> event = new LinkedHashMap<>();
        event.put("actionId", action.getId());
        event.put("deviceId", action.getDevice().getId());
        event.put("kind", action.getKind());
        event.put("status", action.getStatus());
        liveEventService.publish("action_updated", event);
    }

    private ActionDto toDto(ActionEntity act) {
        DeviceEntity d = act.getDevice();
        return new ActionDto(
                act.getId(),
                d.getId(),
                d.getIp(),
                d.getHostname(),
                act.getKind(),
                act.getReason(),
                act.getRequestedBy(),
                act.getApprovedBy(),
                act.getStatus(),
                act.getResult(),
                act.getCreatedAt(),
                act.getUpdatedAt()
        );
    }
}
