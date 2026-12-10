package com.smtpproxy.ai.routing;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;

/**
 * Operator settings (env, see application.yml).
 *
 * @param provider          default provider: anthropic | gemini | openai ({@code AI_PROVIDER})
 * @param model             default model ({@code AI_MODEL})
 * @param anthropicBaseUrl  {@code AI_ANTHROPIC_BASE_URL}
 * @param anthropicEffort   {@code AI_ANTHROPIC_EFFORT}; blank sends none
 * @param geminiBaseUrl     {@code AI_GEMINI_BASE_URL}
 * @param openaiBaseUrl     {@code AI_OPENAI_BASE_URL}, including /v1
 * @param maxOutputTokens   output cap per call, thinking included
 * @param timeoutSeconds    provider call timeout ({@code AI_TIMEOUT_SECONDS})
 * @param maxMessageBytes   raw message size cap ({@code AI_MAX_MESSAGE_BYTES})
 * @param maxContextBytes   tenant context size cap
 * @param maxBodyChars      extracted body cut-off
 * @param maxInputTokens    cap on the email part of the prompt, estimated ({@code AI_MAX_INPUT_TOKENS});
 *                          a request can only lower it
 * @param redaction         PII redaction with the Presidio analyzer before the provider call
 * @param tenantOverridesFile operator per-tenant routing ({@code AI_TENANT_OVERRIDES_FILE})
 * @param keyCheckUrl       management API base URL for tenant key checks ({@code AI_KEY_CHECK_URL})
 */
@ConfigurationProperties(prefix = "ai")
public record AiSettings(String provider, String model, String anthropicBaseUrl, String anthropicEffort,
                         String geminiBaseUrl, String openaiBaseUrl, int maxOutputTokens, int timeoutSeconds,
                         int maxMessageBytes, int maxContextBytes, int maxBodyChars, int maxInputTokens,
                         Redaction redaction, String tenantOverridesFile, String keyCheckUrl) {

    /**
     * @param enabled        {@code AI_REDACT_PII}; off only for a self-hosted model (10f) or tests
     * @param presidioUrl    Presidio analyzer base URL ({@code AI_PRESIDIO_URL}); required when enabled
     * @param timeoutSeconds one analyzer call ({@code AI_PRESIDIO_TIMEOUT_SECONDS})
     * @param entities       Presidio entity types replaced by placeholders ({@code AI_REDACT_ENTITIES})
     * @param scoreThreshold minimum analyzer score ({@code AI_REDACT_SCORE_THRESHOLD})
     */
    public record Redaction(boolean enabled, String presidioUrl, int timeoutSeconds, List<String> entities,
                            double scoreThreshold) {
        public Redaction {
            entities = entities == null ? List.of() : List.copyOf(entities);
        }

        public static Redaction off() {
            return new Redaction(false, null, 0, List.of(), 0);
        }
    }
}
