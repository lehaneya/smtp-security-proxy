package com.smtpproxy.ai.llm;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.smtpproxy.ai.prompt.PromptParts;
import com.smtpproxy.ai.prompt.VerdictParser;
import com.smtpproxy.ai.prompt.VerdictSchema;

import java.net.http.HttpClient;
import java.util.concurrent.CompletableFuture;

/**
 * Claude via the Messages API ({@code POST /v1/messages}). JSON comes from structured outputs
 * ({@code output_config.format}); forced tool use is refused by current Claude models, so it is
 * not used. The instructions and the tenant context are two system blocks, each with a cache
 * breakpoint, so a tenant's second message reads both from the prompt cache.
 */
public class AnthropicProvider extends HttpLlmProvider {

    public static final String NAME = "anthropic";
    public static final String DEFAULT_BASE_URL = "https://api.anthropic.com";
    static final String API_VERSION = "2026-10-21";

    private final String effort;
    private final int maxTokens;

    /**
     * @param effort    {@code output_config.effort} (low … max), or blank to send none
     *                  (for models that don't take it)
     * @param maxTokens output cap, thinking included
     */
    public AnthropicProvider(String baseUrl, String apiKey, String effort, int maxTokens, HttpClient http) {
        super(baseUrl, apiKey, http);
        this.effort = effort == null ? "" : effort.strip();
        this.maxTokens = maxTokens;
    }

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public CompletableFuture<LlmVerdict> inspect(LlmInspectRequest request) {
        return send(post("v1/messages", body(request), request.timeout())
                        .header("x-api-key", apiKey == null ? "" : apiKey)
                        .header("anthropic-version", API_VERSION)
                        .build(),
                request.timeout(),
                json -> parse(json, request));
    }

    ObjectNode body(LlmInspectRequest request) {
        PromptParts p = request.prompt();
        ObjectNode body = MAPPER.createObjectNode();
        body.put("model", request.model());
        body.put("max_tokens", maxTokens);
        ArrayNode system = body.putArray("system");
        system.add(cachedText(p.instructions()));
        system.add(cachedText(p.tenantContext()));
        ObjectNode user = body.putArray("messages").addObject();
        user.put("role", "user");
        user.put("content", p.message());
        ObjectNode output = body.putObject("output_config");
        ObjectNode format = output.putObject("format");
        format.put("type", "json_schema");
        format.set("schema", VerdictSchema.jsonSchema());
        if (!effort.isEmpty()) output.put("effort", effort);
        return body;
    }

    private static ObjectNode cachedText(String text) {
        ObjectNode block = MAPPER.createObjectNode();
        block.put("type", "text");
        block.put("text", text);
        block.putObject("cache_control").put("type", "ephemeral");
        return block;
    }

    private LlmVerdict parse(JsonNode json, LlmInspectRequest request) {
        String stop = json.path("stop_reason").asText("");
        if (stop.equals("refusal")) {
            throw new LlmException(LlmException.Kind.REFUSED, NAME + ": refused ("
                    + json.path("stop_details").path("category").asText("unspecified") + ")");
        }
        if (stop.equals("max_tokens")) {
            throw new LlmException(LlmException.Kind.INVALID_OUTPUT, NAME + ": reply cut off at max_tokens");
        }
        StringBuilder text = new StringBuilder();
        for (JsonNode block : json.path("content")) {
            if ("text".equals(block.path("type").asText())) text.append(block.path("text").asText());
        }
        JsonNode u = json.path("usage");
        long cacheRead = u.path("cache_read_input_tokens").asLong(0);
        LlmUsage usage = new LlmUsage(
                u.path("input_tokens").asLong(0) + cacheRead + u.path("cache_creation_input_tokens").asLong(0),
                u.path("output_tokens").asLong(0), cacheRead);
        return VerdictParser.parse(text.toString(), request.checks(), usage);
    }
}
