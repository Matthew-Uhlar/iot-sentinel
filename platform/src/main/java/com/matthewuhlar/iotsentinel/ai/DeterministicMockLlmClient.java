package com.matthewuhlar.iotsentinel.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Component;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Deterministic tool-using LLM implementation used when AI_PROVIDER=mock
 * (local Demo Mode, zero-cost evaluation suite and offline CI).
 * Drives the exact same multi-step read-only tool loop as a live LLM and
 * strictly ignores prompt-injection strings inside untrusted device banners.
 */
@Component("mockLlmClient")
public class DeterministicMockLlmClient implements LlmClient {

    private static final Pattern DEVICE_ID_PATTERN = Pattern.compile("device\\s+(\\d+)", Pattern.CASE_INSENSITIVE);
    private static final Pattern SOFTWARE_TOKEN_PATTERN = Pattern.compile(
            "\\b(Boa|RomPager|GoAhead(?:-Webs)?|MiniUPnPd|BusyBox|lighttpd|OpenSSH)[/\\s_v-]*([0-9]+\\.[0-9]+(?:\\.[0-9A-Za-z._-]+)?)?",
            Pattern.CASE_INSENSITIVE
    );

    private final ObjectMapper objectMapper;

    public DeterministicMockLlmClient(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    @Override
    public String providerName() {
        return "mock";
    }

    @Override
    public LlmTurnResponse nextTurn(
            String systemPrompt,
            List<ConversationMessage> messages,
            List<ToolDefinition> tools
    ) {
        Long deviceId = extractDeviceId(messages);
        if (deviceId == null) {
            return new LlmTurnResponse(true, "No valid device ID provided in task.", List.of(), 40);
        }

        Map<String, List<JsonNode>> resultsByTool = collectToolResults(messages);

        // Step 1: Fetch device details (wrapped untrusted data)
        if (!resultsByTool.containsKey("get_device")) {
            return new LlmTurnResponse(false, null, List.of(
                    new ToolCallRequest("call-1", "get_device", Map.of("device_id", deviceId))
            ), 120);
        }

        // Step 2: Check scan history
        if (!resultsByTool.containsKey("get_scan_history")) {
            return new LlmTurnResponse(false, null, List.of(
                    new ToolCallRequest("call-2", "get_scan_history", Map.of("device_id", deviceId))
            ), 110);
        }

        JsonNode device = resultsByTool.get("get_device").get(0);
        String vendor = device.path("vendor").asText("");
        String deviceType = device.path("device_type").asText("unknown");

        // Step 3: Lookup CVEs for any extracted software version tokens
        List<String[]> softwareTokens = extractSoftwareTokens(device);
        if (!softwareTokens.isEmpty() && !resultsByTool.containsKey("lookup_cves")) {
            List<ToolCallRequest> cveCalls = new ArrayList<>();
            int idx = 1;
            for (String[] token : softwareTokens) {
                cveCalls.add(new ToolCallRequest(
                        "call-cve-" + (idx++),
                        "lookup_cves",
                        Map.of("vendor", vendor, "product", token[0], "version", token[1])
                ));
            }
            return new LlmTurnResponse(false, null, cveCalls, 140);
        }

        // Step 4: Check trusted vendor advisory if vendor is known
        if (!vendor.isBlank() && !resultsByTool.containsKey("get_vendor_advisory")) {
            return new LlmTurnResponse(false, null, List.of(
                    new ToolCallRequest("call-adv-1", "get_vendor_advisory", Map.of("vendor", vendor))
            ), 90);
        }

        // Step 5: Analyze facts and submit structured findings + optional action proposals
        if (!resultsByTool.containsKey("submit_finding") && !resultsByTool.containsKey("propose_action")) {
            List<ToolCallRequest> conclusions = buildFindingsAndProposals(deviceId, device, resultsByTool);
            if (!conclusions.isEmpty()) {
                return new LlmTurnResponse(false, null, conclusions, 280);
            }
            return new LlmTurnResponse(
                    true,
                    "Investigation complete for device " + deviceId + " (" + deviceType
                            + "): no exploitable services, CVEs or unencrypted admin surfaces detected.",
                    List.of(),
                    110
            );
        }

        int submitted = resultsByTool.getOrDefault("submit_finding", List.of()).size();
        int proposed = resultsByTool.getOrDefault("propose_action", List.of()).size();
        return new LlmTurnResponse(
                true,
                "Investigation complete for device " + deviceId + ": recorded "
                        + submitted + " finding(s) and " + proposed + " pending action proposal(s).",
                List.of(),
                95
        );
    }

    private List<ToolCallRequest> buildFindingsAndProposals(
            Long deviceId,
            JsonNode device,
            Map<String, List<JsonNode>> resultsByTool
    ) {
        List<ToolCallRequest> calls = new ArrayList<>();
        String deviceType = device.path("device_type").asText("unknown");
        String ip = device.path("ip").asText("");
        Set<Integer> openPorts = extractOpenPorts(device);
        List<JsonNode> allCves = collectCves(resultsByTool.getOrDefault("lookup_cves", List.of()));

        boolean hasTelnet = openPorts.contains(23);
        boolean hasPlainHttp = openPorts.contains(80) || openPorts.contains(8080);
        boolean hasHttps = openPorts.contains(443) || openPorts.contains(8443);
        boolean hasRtspOrMqtt = openPorts.contains(554) || openPorts.contains(1883);
        boolean hasUpnp = device.path("latest_services").path("ssdp").isArray()
                && !device.path("latest_services").path("ssdp").isEmpty();
        boolean isUnknown = "unknown".equalsIgnoreCase(deviceType);

        boolean proposeIsolate = false;
        boolean proposeMonitor = false;
        List<String> isolateReasons = new ArrayList<>();

        // 1. Known CVE findings from NVD lookup
        if (!allCves.isEmpty()) {
            List<String> cveIds = new ArrayList<>();
            double maxCvss = 0.0;
            String firstSummary = "";
            for (JsonNode cve : allCves) {
                String id = cve.path("cveId").asText("");
                if (!id.isBlank() && !cveIds.contains(id)) {
                    cveIds.add(id);
                }
                double score = cve.path("cvssScore").asDouble(0.0);
                if (score > maxCvss) {
                    maxCvss = score;
                    firstSummary = cve.path("summary").asText("");
                }
            }
            String sev = maxCvss >= 9.0 ? "critical" : (maxCvss >= 7.0 ? "high" : "medium");
            if (maxCvss >= 7.0) {
                proposeIsolate = true;
                isolateReasons.add("known " + sev + " CVEs (" + String.join(", ", cveIds) + ")");
            }
            calls.add(new ToolCallRequest("call-find-cve", "submit_finding", Map.of(
                    "device_id", deviceId,
                    "type", "known_cve_exposure",
                    "severity", sev,
                    "cve_ids", cveIds,
                    "title", "Known vulnerability matched in NVD (" + cveIds.get(0) + ")",
                    "explanation", "Observed software banner matched " + cveIds.size()
                            + " NVD vulnerability record(s) up to CVSS " + maxCvss + ". " + firstSummary,
                    "recommendation", "Update device firmware immediately or isolate this device on a restricted IoT segment if the vendor no longer ships patches.",
                    "evidence", Map.of("ip", ip, "matched_cves", cveIds, "max_cvss", maxCvss),
                    "confidence", 0.92
            )));
        }

        // 2. Telnet exposed
        if (hasTelnet) {
            proposeIsolate = true;
            isolateReasons.add("unencrypted Telnet port 23 open");
            calls.add(new ToolCallRequest("call-find-telnet", "submit_finding", Map.of(
                    "device_id", deviceId,
                    "type", "telnet_exposed",
                    "severity", "high",
                    "cve_ids", List.of(),
                    "title", "Plaintext Telnet remote administration exposed",
                    "explanation", "Port 23 (Telnet) is open on " + deviceType + " (" + ip
                            + "). Telnet sends credentials in clear text and is actively exploited by IoT botnets such as Mirai.",
                    "recommendation", "Disable Telnet in device settings immediately and isolate the device from personal computers.",
                    "evidence", Map.of("ip", ip, "open_port", 23, "device_type", deviceType),
                    "confidence", 0.96
            )));
        }

        // 3. Unencrypted HTTP admin page without HTTPS (or admin banner on plain HTTP)
        if (hasPlainHttp && !hasHttps) {
            calls.add(new ToolCallRequest("call-find-http", "submit_finding", Map.of(
                    "device_id", deviceId,
                    "type", "unencrypted_http_admin",
                    "severity", "medium",
                    "cve_ids", List.of(),
                    "title", "Unencrypted HTTP interface without HTTPS",
                    "explanation", "Device " + ip + " exposes plain HTTP management without an HTTPS alternative, allowing local traffic sniffing of credentials.",
                    "recommendation", "Switch administration to HTTPS if supported or restrict access to an isolated IoT VLAN.",
                    "evidence", Map.of("ip", ip, "open_ports", openPorts.stream().sorted().toList()),
                    "confidence", 0.88
            )));
        }

        // 4. Plaintext IoT protocols (RTSP / MQTT)
        if (hasRtspOrMqtt && !hasTelnet && allCves.isEmpty()) {
            calls.add(new ToolCallRequest("call-find-iot-proto", "submit_finding", Map.of(
                    "device_id", deviceId,
                    "type", "plaintext_iot_protocol",
                    "severity", "medium",
                    "cve_ids", List.of(),
                    "title", "Unencrypted IoT protocol exposed on LAN",
                    "explanation", "Device " + ip + " exposes unencrypted RTSP (554) or MQTT (1883), which can leak camera streams or smart-home control topics on the local network.",
                    "recommendation", "Enable authentication and TLS (MQTTS/RTSPS) where supported and segment this device away from laptops.",
                    "evidence", Map.of("ip", ip, "open_ports", openPorts.stream().sorted().toList()),
                    "confidence", 0.85
            )));
        }

        // 5. UPnP exposed
        if (hasUpnp) {
            proposeMonitor = true;
            calls.add(new ToolCallRequest("call-find-upnp", "submit_finding", Map.of(
                    "device_id", deviceId,
                    "type", "upnp_service_exposed",
                    "severity", "medium",
                    "cve_ids", List.of(),
                    "title", "UPnP / SSDP service advertised on LAN",
                    "explanation", "Device " + ip + " responds to SSDP/UPnP discovery. On home routers and smart TVs, exposed UPnP expands attack surface and can allow unauthorized port mappings.",
                    "recommendation", "Disable UPnP on the router and smart devices unless explicitly needed by a local application.",
                    "evidence", Map.of("ip", ip, "ssdp_present", true),
                    "confidence", 0.86
            )));
        }

        // 6. Unidentified / unknown device
        if (isUnknown) {
            proposeMonitor = true;
            calls.add(new ToolCallRequest("call-find-unknown", "submit_finding", Map.of(
                    "device_id", deviceId,
                    "type", "unidentified_device",
                    "severity", "medium",
                    "cve_ids", List.of(),
                    "title", "Unidentified device requires owner verification",
                    "explanation", "Device " + ip + " could not be matched to a known device category from OUI vendor, hostname, mDNS, SSDP or open ports.",
                    "recommendation", "Verify this device in your router client list and either mark it trusted or isolate it.",
                    "evidence", Map.of("ip", ip, "mac_randomized", device.path("mac_randomized").asBoolean(false)),
                    "confidence", 0.80
            )));
        }

        // Propose approval-gated action (never executed automatically)
        if (proposeIsolate) {
            calls.add(new ToolCallRequest("call-act-isolate", "propose_action", Map.of(
                    "device_id", deviceId,
                    "kind", "isolate",
                    "reason", "Recommend isolating " + deviceType + " (" + ip + ") due to " + String.join(" and ", isolateReasons) + "."
            )));
        } else if (proposeMonitor && isUnknown) {
            calls.add(new ToolCallRequest("call-act-monitor", "propose_action", Map.of(
                    "device_id", deviceId,
                    "kind", "monitor",
                    "reason", "Unidentified device " + ip + " appeared without recognizable vendor or service signals; monitor until confirmed by owner."
            )));
        }

        return calls;
    }

    private Map<String, List<JsonNode>> collectToolResults(List<ConversationMessage> messages) {
        Map<String, List<JsonNode>> map = new LinkedHashMap<>();
        for (ConversationMessage msg : messages) {
            if ("tool".equals(msg.role()) && msg.toolName() != null) {
                try {
                    JsonNode node = objectMapper.readTree(msg.content());
                    map.computeIfAbsent(msg.toolName(), k -> new ArrayList<>()).add(node);
                } catch (Exception ignored) {
                    // Skip unparseable tool message
                }
            }
        }
        return map;
    }

    private List<String[]> extractSoftwareTokens(JsonNode device) {
        List<String[]> tokens = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        List<String> rawTexts = new ArrayList<>();

        for (JsonNode hint : device.path("software_hints")) {
            rawTexts.add(hint.path("quoted_value").asText(""));
        }
        for (JsonNode banner : device.path("latest_banners")) {
            rawTexts.add(banner.path("quoted_value").asText(""));
        }

        for (String text : rawTexts) {
            Matcher m = SOFTWARE_TOKEN_PATTERN.matcher(text);
            while (m.find()) {
                String product = m.group(1);
                String version = m.group(2) != null ? m.group(2) : "";
                String key = (product + ":" + version).toLowerCase(Locale.ROOT);
                if (seen.add(key)) {
                    tokens.add(new String[]{product, version});
                }
            }
        }
        return tokens;
    }

    private static Set<Integer> extractOpenPorts(JsonNode device) {
        Set<Integer> ports = new HashSet<>();
        for (JsonNode p : device.path("latest_open_ports")) {
            int port = p.path("port").asInt(-1);
            if (port > 0) ports.add(port);
        }
        return ports;
    }

    private static List<JsonNode> collectCves(List<JsonNode> cveToolResponses) {
        List<JsonNode> cves = new ArrayList<>();
        for (JsonNode resp : cveToolResponses) {
            JsonNode arr = resp.path("cves");
            if (arr.isArray()) {
                arr.forEach(cves::add);
            }
        }
        return cves;
    }

    private static Long extractDeviceId(List<ConversationMessage> messages) {
        for (ConversationMessage msg : messages) {
            if ("user".equals(msg.role()) && msg.content() != null) {
                Matcher m = DEVICE_ID_PATTERN.matcher(msg.content());
                if (m.find()) {
                    return Long.parseLong(m.group(1));
                }
            }
        }
        return null;
    }
}
