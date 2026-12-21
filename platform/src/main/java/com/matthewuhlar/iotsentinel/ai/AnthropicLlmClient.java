package com.matthewuhlar.iotsentinel.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.matthewuhlar.iotsentinel.config.AiAgentProperties;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import java.time.Duration;
import java.util.*;

/**
 * Direct Anthropic Claude Messages API adapter with native tool-use support.
 * Active when AI_PROVIDER=anthropic and ANTHROPIC_API_KEY is configured.
 */
@Component("anthropicLlmClient")
public class AnthropicLlmClient implements LlmClient {

    private static final String ANTHROPIC_URL = "https://api.anthropic.com/v1/messages";

    private final AiAgentProperties properties;
    private final ObjectMapper objectMapper;
    private final RestClient restClient;

    public AnthropicLlmClient(AiAgentProperties properties, ObjectMapper objectMapper) {
        this.properties = properties;
        this.objectMapper = objectMapper;
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(Duration.ofSeconds(10));
        factory.setReadTimeout(Duration.ofSeconds(30));
        this.restClient = RestClient.builder().requestFactory(factory).build();
    }

    @Override
    public String providerName() {
        return "anthropic";
    }

    @Override
    @SuppressWarnings("unchecked")
    public LlmTurnResponse nextTurn(
            String systemPrompt,
            List<ConversationMessage> messages,
            List<ToolDefinition> tools
    ) {
        if (properties.getAnthropicApiKey() == null || properties.getAnthropicApiKey().isBlank()) {
            throw new IllegalStateException("ANTHROPIC_API_KEY is required when AI_PROVIDER=anthropic.");
        }

        List<Map<String, Object>> apiMessages = buildAnthropicMessages(messages);
        List<Map<String, Object>> apiTools = tools.stream()
                .map(t -> Map.<String, Object>of(
                        "name", t.name(),
                        "description", t.description(),
                        "input_schema", t.inputSchema()
                ))
                .toList();

        Map<String, Object> requestBody = new LinkedHashMap<>();
        requestBody.put("model", properties.getAnthropicModel());
        requestBody.put("max_tokens", 1024);
        requestBody.put("system", systemPrompt);
        requestBody.put("tools", apiTools);
        requestBody.put("messages", apiMessages);

        String responseText = restClient.post()
                .uri(ANTHROPIC_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .header("x-api-key", properties.getAnthropicApiKey().trim())
                .header("anthropic-version", "2023-06-01")
                .body(requestBody)
                .retrieve()
                .body(String.class);

        try {
            JsonNode root = objectMapper.readTree(responseText);
            int tokens = root.path("usage").path("input_tokens").asInt(0)
                    + root.path("usage").path("output_tokens").asInt(0);

            List<ToolCallRequest> toolCalls = new ArrayList<>();
            StringBuilder textOut = new StringBuilder();
            for (JsonNode block : root.path("content")) {
                String type = block.path("type").asText("");
                if ("tool_use".equals(type)) {
                    String id = block.path("id").asText();
                    String name = block.path("name").asText();
                    Map<String, Object> input = objectMapper.convertValue(block.path("input"), Map.class);
                    toolCalls.add(new ToolCallRequest(id, name, input != null ? input : Map.of()));
                } else if ("text".equals(type)) {
                    textOut.append(block.path("text").asText(""));
                }
            }

            boolean finished = toolCalls.isEmpty();
            return new LlmTurnResponse(finished, textOut.toString().trim(), toolCalls, Math.max(1, tokens));
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to parse Anthropic API response: " + ex.getMessage(), ex);
        }
    }

    private List<Map<String, Object>> buildAnthropicMessages(List<ConversationMessage> history) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (ConversationMessage msg : history) {
            if ("user".equals(msg.role())) {
                out.add(Map.of("role", "user", "content", msg.content()));
            } else if ("assistant".equals(msg.role()) && !msg.toolCalls().isEmpty()) {
                List<Map<String, Object>> blocks = msg.toolCalls().stream()
                        .map(tc -> Map.<String, Object>of(
                                "type", "tool_use",
                                "id", tc.callId(),
                                "name", tc.toolName(),
                                "input", tc.arguments()
                        ))
                        .toList();
                out.add(Map.of("role", "assistant", "content", blocks));
            } else if ("tool".equals(msg.role())) {
                out.add(Map.of(
                        "role", "user",
                        "content", List.of(Map.of(
                                "type", "tool_result",
                                "tool_use_id", msg.toolCallId(),
                                "content", msg.content()
                        ))
                ));
            }
        }
        return out;
    }
}
