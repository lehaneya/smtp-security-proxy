package com.smtpproxy.ai.llm;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.smtpproxy.ai.prompt.PromptParts;
import com.smtpproxy.ai.prompt.VerdictParser;
import com.smtpproxy.ai.prompt.VerdictSchema;

import java.net.http.HttpClient;
import java.util.Iterator;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;

/**
 * Gemini via {@code models/{model}:generateContent}. JSON comes from {@code responseSchema},
 * which takes Gemini's OpenAPI-style schema: upper-case types and no {@code additionalProperties}
 * ({@link #toGeminiSchema}). The instructions and tenant context form the system instruction, a
 * stable prefix that Gemini's implicit caching can reuse.
 */
public class GeminiProvider extends HttpLlmProvider {

    public static final String NAME = "gemini";
    public static final String DEFAULT_BASE_URL = "https://generativelanguage.googleapis.com";
    private static final Set<String> REFUSAL_REASONS =
            Set.of("SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII", "IMAGE_SAFETY");

    private final int maxTokens;

    public GeminiProvider(String baseUrl, String apiKey, int maxTokens, HttpClient http) {
        super(baseUrl, apiKey, http);
        this.maxTokens = maxTokens;
    }

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public CompletableFuture<LlmVerdict> inspect(LlmInspectRequest request) {
        return send(post("v1beta/models/" + request.model() + ":generateContent", body(request), request.timeout())
                        .header("x-goog-api-key", apiKey == null ? "" : apiKey)
                        .build(),
                request.timeout(),
                json -> parse(json, request));
    }

    ObjectNode body(LlmInspectRequest request) {
        PromptParts p = request.prompt();
        ObjectNode body = MAPPER.createObjectNode();
        ArrayNode sys = body.putObject("systemInstruction").putArray("parts");
        sys.addObject().put("text", p.instructions());
        sys.addObject().put("text", p.tenantContext());
        ObjectNode user = body.putArray("contents").addObject();
        user.put("role", "user");
        user.putArray("parts").addObject().put("text", p.message());
        ObjectNode gen = body.putObject("generationConfig");
        gen.put("responseMimeType", "application/json");
        gen.set("responseSchema", toGeminiSchema(VerdictSchema.jsonSchema()));
        gen.put("maxOutputTokens", maxTokens);
        return body;
    }

    /** JSON Schema → Gemini's schema dialect, in place. */
    static ObjectNode toGeminiSchema(ObjectNode schema) {
        schema.remove("additionalProperties");
        JsonNode type = schema.get("type");
        if (type != null && type.isTextual()) schema.put("type", type.asText().toUpperCase(java.util.Locale.ROOT));
        if (schema.get("properties") instanceof ObjectNode props) {
            for (Iterator<Map.Entry<String, JsonNode>> it = props.fields(); it.hasNext(); ) {
                if (it.next().getValue() instanceof ObjectNode child) toGeminiSchema(child);
            }
        }
        if (schema.get("items") instanceof ObjectNode items) toGeminiSchema(items);
        return schema;
    }

    private LlmVerdict parse(JsonNode json, LlmInspectRequest request) {
        String block = json.path("promptFeedback").path("blockReason").asText("");
        if (!block.isEmpty()) {
            throw new LlmException(LlmException.Kind.REFUSED, NAME + ": prompt blocked (" + block + ")");
        }
        JsonNode candidate = json.path("candidates").path(0);
        String finish = candidate.path("finishReason").asText("");
        if (REFUSAL_REASONS.contains(finish)) {
            throw new LlmException(LlmException.Kind.REFUSED, NAME + ": refused (" + finish + ")");
        }
        if (finish.equals("MAX_TOKENS")) {
            throw new LlmException(LlmException.Kind.INVALID_OUTPUT, NAME + ": reply cut off at maxOutputTokens");
        }
        StringBuilder text = new StringBuilder();
        for (JsonNode part : candidate.path("content").path("parts")) {
            if (!part.path("thought").asBoolean(false)) text.append(part.path("text").asText(""));
        }
        JsonNode u = json.path("usageMetadata");
        LlmUsage usage = new LlmUsage(u.path("promptTokenCount").asLong(0),
                u.path("candidatesTokenCount").asLong(0) + u.path("thoughtsTokenCount").asLong(0),
                u.path("cachedContentTokenCount").asLong(0));
        return VerdictParser.parse(text.toString(), request.checks(), usage);
    }
}
