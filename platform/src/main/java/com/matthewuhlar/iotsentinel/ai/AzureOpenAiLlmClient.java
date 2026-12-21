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
 * Azure OpenAI Chat Completions adapter with function/tool calling support
 * (usable with Azure for Students credit when AI_PROVIDER=azure-openai).
 */
@Component("azureOpenAiLlmClient")
public class AzureOpenAiLlmClient implements LlmClient {

    private final AiAgentProperties properties;
    private final ObjectMapper objectMapper;
    private final RestClient restClient;

    public AzureOpenAiLlmClient(AiAgentProperties properties, ObjectMapper objectMapper) {
        this.properties = properties;
        this.objectMapper = objectMapper;
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(Duration.ofSeconds(10));
        factory.setReadTimeout(Duration.ofSeconds(30));
        this.restClient = RestClient.builder().requestFactory(factory).build();
    }

    @Override
    public String providerName() {
        return "azure-openai";
    }

    @Override
    @SuppressWarnings("unchecked")
    public LlmTurnResponse nextTurn(
            String systemPrompt,
            List<ConversationMessage> messages,
            List<ToolDefinition> tools
    ) {
        if (properties.getAzureOpenaiEndpoint() == null || properties.getAzureOpenaiEndpoint().isBlank()
                || properties.getAzureOpenaiApiKey() == null || properties.getAzureOpenaiApiKey().isBlank()) {
            throw new IllegalStateException(
                    "AZURE_OPENAI_ENDPOINT and AZURE_OPENAI_API_KEY are required when AI_PROVIDER=azure-openai."
            );
        }

        String base = properties.getAzureOpenaiEndpoint().trim().replaceAll("/+$", "");
        String url = base + "/openai/deployments/" + properties.getAzureOpenaiDeployment()
                + "/chat/completions?api-version=2024-06-01";

        List<Map<String, Object>> apiMessages = new ArrayList<>();
        apiMessages.add(Map.of("role", "system", "content", systemPrompt));
        for (ConversationMessage msg : messages) {
            if ("user".equals(msg.role())) {
                apiMessages.add(Map.of("role", "user", "content", msg.content()));
            } else if ("assistant".equals(msg.role()) && !msg.toolCalls().isEmpty()) {
                List<Map<String, Object>> calls = new ArrayList<>();
                for (ToolCallRequest tc : msg.toolCalls()) {
                    try {
                        calls.add(Map.of(
                                "id", tc.callId(),
                                "type", "function",
                                "function", Map.of(
                                        "name", tc.toolName(),
                                        "arguments", objectMapper.writeValueAsString(tc.arguments())
                                )
                        ));
                    } catch (Exception ignored) {}
                }
                Map<String, Object> assistantMsg = new LinkedHashMap<>();
                assistantMsg.put("role", "assistant");
                assistantMsg.put("content", "");
                assistantMsg.put("tool_calls", calls);
                apiMessages.add(assistantMsg);
            } else if ("tool".equals(msg.role())) {
                apiMessages.add(Map.of(
                        "role", "tool",
                        "tool_call_id", msg.toolCallId(),
                        "content", msg.content()
                ));
            }
        }

        List<Map<String, Object>> apiTools = tools.stream()
                .map(t -> Map.<String, Object>of(
                        "type", "function",
                        "function", Map.of(
                                "name", t.name(),
                                "description", t.description(),
                                "parameters", t.inputSchema()
                        )
                ))
                .toList();

        Map<String, Object> body = Map.of(
                "messages", apiMessages,
                "tools", apiTools,
                "temperature", 0.1
        );

        String responseText = restClient.post()
                .uri(url)
                .contentType(MediaType.APPLICATION_JSON)
                .header("api-key", properties.getAzureOpenaiApiKey().trim())
                .body(body)
                .retrieve()
                .body(String.class);

        try {
            JsonNode root = objectMapper.readTree(responseText);
            int tokens = root.path("usage").path("total_tokens").asInt(1);
            JsonNode messageNode = root.path("choices").path(0).path("message");

            List<ToolCallRequest> toolCalls = new ArrayList<>();
            for (JsonNode tc : messageNode.path("tool_calls")) {
                String id = tc.path("id").asText();
                String name = tc.path("function").path("name").asText();
                String argsJson = tc.path("function").path("arguments").asText("{}");
                Map<String, Object> parsedArgs = objectMapper.readValue(argsJson, Map.class);
                toolCalls.add(new ToolCallRequest(id, name, parsedArgs != null ? parsedArgs : Map.of()));
            }

            String content = messageNode.path("content").asText("");
            return new LlmTurnResponse(toolCalls.isEmpty(), content.trim(), toolCalls, Math.max(1, tokens));
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to parse Azure OpenAI response: " + ex.getMessage(), ex);
        }
    }
}
