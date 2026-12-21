package com.matthewuhlar.iotsentinel.ai;

import java.util.List;
import java.util.Map;

/**
 * Provider-agnostic LLM interface keeping Anthropic Claude, Azure OpenAI and the
 * deterministic local mock agent cleanly swappable without changing the agent loop.
 */
public interface LlmClient {

    String providerName();

    LlmTurnResponse nextTurn(
            String systemPrompt,
            List<ConversationMessage> messages,
            List<ToolDefinition> tools
    );

    record ToolDefinition(
            String name,
            String description,
            Map<String, Object> inputSchema
    ) {}

    record ToolCallRequest(
            String callId,
            String toolName,
            Map<String, Object> arguments
    ) {}

    record ConversationMessage(
            String role,
            String content,
            String toolCallId,
            String toolName,
            List<ToolCallRequest> toolCalls
    ) {
        public static ConversationMessage user(String content) {
            return new ConversationMessage("user", content, null, null, List.of());
        }

        public static ConversationMessage assistantToolCalls(List<ToolCallRequest> calls) {
            return new ConversationMessage("assistant", "", null, null, calls);
        }

        public static ConversationMessage toolResult(String callId, String toolName, String content) {
            return new ConversationMessage("tool", content, callId, toolName, List.of());
        }
    }

    record LlmTurnResponse(
            boolean finished,
            String finalSummary,
            List<ToolCallRequest> toolCalls,
            int tokensUsed
    ) {}
}
