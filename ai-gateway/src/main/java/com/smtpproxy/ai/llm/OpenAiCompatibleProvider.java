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
 * Any OpenAI-compatible Chat Completions endpoint ({@code {base}/chat/completions}, base
 * including {@code /v1}): OpenAI itself, and later a self-hosted vLLM or Ollama (10f). JSON
 * comes from {@code response_format: json_schema} with {@code strict: true}. The instructions and
 * tenant context are one system message (some chat templates take only one), still a stable
 * prefix for automatic prompt caching. {@code store: false} is sent explicitly, so the completion
 * is never kept as a stored conversation (servers that don't know the field ignore it).
 */
public class OpenAiCompatibleProvider extends HttpLlmProvider {

    public static final String NAME = "openai";
    public static final String DEFAULT_BASE_URL = "https://api.openai.com/v1";

    private final int maxTokens;

    public OpenAiCompatibleProvider(String baseUrl, String apiKey, int maxTokens, HttpClient http) {
        super(baseUrl, apiKey, http);
        this.maxTokens = maxTokens;
    }

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public CompletableFuture<LlmVerdict> inspect(LlmInspectRequest request) {
        return send(post("chat/completions", body(request), request.timeout())
                        .header("Authorization", "Bearer " + (apiKey == null ? "" : apiKey))
                        .build(),
                request.timeout(),
                json -> parse(json, request));
    }

    ObjectNode body(LlmInspectRequest request) {
        PromptParts p = request.prompt();
        ObjectNode body = MAPPER.createObjectNode();
        body.put("model", request.model());
        body.put("max_completion_tokens", maxTokens);
        body.put("store", false);   // never keep the completion as a stored conversation
        ArrayNode messages = body.putArray("messages");
        ObjectNode system = messages.addObject();
        system.put("role", "system");
        system.put("content", p.instructions() + "\n\n" + p.tenantContext());
        ObjectNode user = messages.addObject();
        user.put("role", "user");
        user.put("content", p.message());
        ObjectNode format = body.putObject("response_format");
        format.put("type", "json_schema");
        ObjectNode schema = format.putObject("json_schema");
        schema.put("name", VerdictSchema.NAME);
        schema.put("strict", true);
        schema.set("schema", VerdictSchema.jsonSchema());
        return body;
    }

    private LlmVerdict parse(JsonNode json, LlmInspectRequest request) {
        JsonNode choice = json.path("choices").path(0);
        JsonNode message = choice.path("message");
        if (message.hasNonNull("refusal") && !message.path("refusal").asText().isBlank()) {
            throw new LlmException(LlmException.Kind.REFUSED, NAME + ": refused");
        }
        String finish = choice.path("finish_reason").asText("");
        if (finish.equals("content_filter")) {
            throw new LlmException(LlmException.Kind.REFUSED, NAME + ": refused (content_filter)");
        }
        if (finish.equals("length")) {
            throw new LlmException(LlmException.Kind.INVALID_OUTPUT, NAME + ": reply cut off at max tokens");
        }
        JsonNode u = json.path("usage");
        LlmUsage usage = new LlmUsage(u.path("prompt_tokens").asLong(0), u.path("completion_tokens").asLong(0),
                u.path("prompt_tokens_details").path("cached_tokens").asLong(0));
        return VerdictParser.parse(message.path("content").asText(""), request.checks(), usage);
    }
}
