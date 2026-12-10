package com.smtpproxy.ai.llm;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import com.github.tomakehurst.wiremock.verification.LoggedRequest;
import com.smtpproxy.ai.prompt.PromptParts;
import com.smtpproxy.common.ai.AiCategory;
import com.smtpproxy.common.ai.AiSeverity;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Set;
import java.util.concurrent.CompletionException;

import static com.github.tomakehurst.wiremock.client.WireMock.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Test plan AI-01: every adapter against WireMock — valid, invalid, refusal, timeout, 429, 5xx. */
class ProviderAdaptersTest {

    static WireMockServer wm;
    static final ObjectMapper M = new ObjectMapper();
    static final Set<AiCategory> CHECKS = Set.of(AiCategory.BEC_PAYMENT_FRAUD, AiCategory.BEC_IMPERSONATION);
    static final String GOOD = "{\"findings\":[{\"category\":\"BEC_PAYMENT_FRAUD\",\"confidence\":0.91,"
            + "\"severity\":\"HIGH\",\"reason\":\"Requests new bank details; claims to be Acme from a lookalike domain\"}]}";

    @BeforeAll static void start() { wm = new WireMockServer(WireMockConfiguration.options().dynamicPort()); wm.start(); }
    @AfterAll static void stop() { wm.stop(); }
    @BeforeEach void reset() { wm.resetAll(); }

    static LlmInspectRequest request(Duration timeout) {
        return new LlmInspectRequest("m-1", new PromptParts("INSTRUCTIONS", "ORGANISATION CONTEXT:\n{}", "MESSAGE"),
                CHECKS, timeout);
    }

    static LlmVerdict ok(LlmProvider p) {
        return p.inspect(request(Duration.ofSeconds(5))).join();
    }

    static LlmException.Kind failure(LlmProvider p, Duration timeout) {
        Throwable t = org.assertj.core.api.Assertions.catchThrowable(() -> p.inspect(request(timeout)).join());
        assertThat(t).isInstanceOf(CompletionException.class);
        assertThat(t.getCause()).isInstanceOf(LlmException.class);
        return ((LlmException) t.getCause()).kind();
    }

    static String json(Object o) {
        try { return M.writeValueAsString(o); } catch (Exception e) { throw new RuntimeException(e); }
    }

    static JsonNode sent() throws Exception {
        LoggedRequest r = wm.findAll(anyRequestedFor(anyUrl())).get(0);
        return M.readTree(r.getBodyAsString());
    }

    /** Behaviour shared by every adapter, parameterised by how each wraps a JSON text reply. */
    abstract static class Common {
        abstract LlmProvider provider(String key);
        abstract String path();
        abstract String reply(String text);

        LlmProvider provider() { return provider("test-key"); }

        void stubReply(String body) {
            wm.stubFor(post(urlPathEqualTo(path())).willReturn(okJson(body)));
        }

        @Test void validVerdict() {
            stubReply(reply(GOOD));
            LlmVerdict v = ok(provider());
            assertThat(v.findings()).singleElement().satisfies(f -> {
                assertThat(f.category()).isEqualTo(AiCategory.BEC_PAYMENT_FRAUD);
                assertThat(f.confidence()).isEqualTo(0.91);
                assertThat(f.severity()).isEqualTo(AiSeverity.HIGH);
            });
        }

        @Test void emptyFindingsIsClean() {
            stubReply(reply("{\"findings\":[]}"));
            assertThat(ok(provider()).findings()).isEmpty();
        }

        @Test void notJsonIsInvalidOutput() {
            stubReply(reply("I think this is BEC"));
            assertThat(failure(provider(), Duration.ofSeconds(5))).isEqualTo(LlmException.Kind.INVALID_OUTPUT);
        }

        @Test void categoryNotEnabledIsInvalidOutput() {
            stubReply(reply(GOOD.replace("BEC_PAYMENT_FRAUD", "PHISHING")));
            assertThat(failure(provider(), Duration.ofSeconds(5))).isEqualTo(LlmException.Kind.INVALID_OUTPUT);
        }

        @Test void confidenceOutOfRangeIsInvalidOutput() {
            stubReply(reply(GOOD.replace("0.91", "1.5")));
            assertThat(failure(provider(), Duration.ofSeconds(5))).isEqualTo(LlmException.Kind.INVALID_OUTPUT);
        }

        @Test void extraFieldIsInvalidOutput() {
            stubReply(reply(GOOD.replace("\"severity\"", "\"quote\":\"x\",\"severity\"")));
            assertThat(failure(provider(), Duration.ofSeconds(5))).isEqualTo(LlmException.Kind.INVALID_OUTPUT);
        }

        @Test void rateLimitedCarriesRetryAfter() {
            wm.stubFor(post(urlPathEqualTo(path())).willReturn(aResponse().withStatus(429).withHeader("Retry-After", "7")));
            Throwable t = org.assertj.core.api.Assertions.catchThrowable(
                    () -> provider().inspect(request(Duration.ofSeconds(5))).join());
            LlmException e = (LlmException) t.getCause();
            assertThat(e.kind()).isEqualTo(LlmException.Kind.RATE_LIMITED);
            assertThat(e.retryAfter()).isEqualTo(Duration.ofSeconds(7));
        }

        @Test void serverErrorIsProviderError() {
            wm.stubFor(post(urlPathEqualTo(path())).willReturn(aResponse().withStatus(529)));
            assertThat(failure(provider(), Duration.ofSeconds(5))).isEqualTo(LlmException.Kind.PROVIDER_ERROR);
        }

        @Test void rejectedKeyIsUnconfigured() {
            wm.stubFor(post(urlPathEqualTo(path())).willReturn(aResponse().withStatus(401)));
            assertThat(failure(provider(), Duration.ofSeconds(5))).isEqualTo(LlmException.Kind.UNCONFIGURED);
        }

        @Test void missingKeyIsUnconfiguredWithoutACall() {
            assertThat(failure(provider(""), Duration.ofSeconds(5))).isEqualTo(LlmException.Kind.UNCONFIGURED);
            assertThat(wm.getAllServeEvents()).isEmpty();
        }

        @Test void slowProviderTimesOut() {
            wm.stubFor(post(urlPathEqualTo(path())).willReturn(okJson(reply(GOOD)).withFixedDelay(2_000)));
            assertThat(failure(provider(), Duration.ofMillis(300))).isEqualTo(LlmException.Kind.TIMEOUT);
        }

        @Test void errorsNeverCarryTheReplyText() {
            stubReply(reply("{\"findings\":[{\"category\":\"SECRET-MAIL-TEXT\"}]}"));
            Throwable t = org.assertj.core.api.Assertions.catchThrowable(
                    () -> provider().inspect(request(Duration.ofSeconds(5))).join());
            assertThat(t.getCause().getMessage()).doesNotContain("SECRET-MAIL-TEXT");
        }
    }

    @Nested class Anthropic extends Common {
        LlmProvider provider(String key) {
            return new AnthropicProvider(wm.baseUrl(), key, "low", 2048, HttpLlmProvider.defaultClient());
        }
        String path() { return "/v1/messages"; }
        String reply(String text) {
            return json(java.util.Map.of("stop_reason", "end_turn",
                    "content", java.util.List.of(java.util.Map.of("type", "text", "text", text)),
                    "usage", java.util.Map.of("input_tokens", 10, "output_tokens", 5,
                            "cache_read_input_tokens", 900, "cache_creation_input_tokens", 0)));
        }

        @Test void requestShape() throws Exception {
            stubReply(reply(GOOD));
            LlmVerdict v = ok(provider());
            assertThat(v.usage()).isEqualTo(new LlmUsage(910, 5, 900));
            LoggedRequest r = wm.findAll(anyRequestedFor(anyUrl())).get(0);
            assertThat(r.getHeader("x-api-key")).isEqualTo("test-key");
            assertThat(r.getHeader("anthropic-version")).isEqualTo(AnthropicProvider.API_VERSION);
            JsonNode b = sent();
            assertThat(b.path("model").asText()).isEqualTo("m-1");
            // Instructions, then tenant context, both cached; the message last.
            assertThat(b.path("system").get(0).path("text").asText()).isEqualTo("INSTRUCTIONS");
            assertThat(b.path("system").get(1).path("text").asText()).startsWith("ORGANISATION CONTEXT");
            assertThat(b.path("system").get(0).path("cache_control").path("type").asText()).isEqualTo("ephemeral");
            assertThat(b.path("system").get(1).path("cache_control").path("type").asText()).isEqualTo("ephemeral");
            assertThat(b.path("messages").get(0).path("content").asText()).isEqualTo("MESSAGE");
            assertThat(b.path("output_config").path("format").path("type").asText()).isEqualTo("json_schema");
            assertThat(b.path("output_config").path("format").path("schema").path("required").get(0).asText())
                    .isEqualTo("findings");
            assertThat(b.path("output_config").path("effort").asText()).isEqualTo("low");
            assertThat(b.has("tool_choice")).isFalse();
        }

        @Test void refusalIsRefused() {
            stubReply("{\"stop_reason\":\"refusal\",\"stop_details\":{\"category\":\"cyber\"},\"content\":[]}");
            assertThat(failure(provider(), Duration.ofSeconds(5))).isEqualTo(LlmException.Kind.REFUSED);
        }

        @Test void cutOffIsInvalidOutput() {
            stubReply("{\"stop_reason\":\"max_tokens\",\"content\":[{\"type\":\"text\",\"text\":\"{\\\"find\"}]}");
            assertThat(failure(provider(), Duration.ofSeconds(5))).isEqualTo(LlmException.Kind.INVALID_OUTPUT);
        }

        @Test void blankEffortIsNotSent() throws Exception {
            stubReply(reply(GOOD));
            ok(new AnthropicProvider(wm.baseUrl(), "k", "", 2048, HttpLlmProvider.defaultClient()));
            assertThat(sent().path("output_config").has("effort")).isFalse();
        }
    }

    @Nested class Gemini extends Common {
        LlmProvider provider(String key) {
            return new GeminiProvider(wm.baseUrl(), key, 2048, HttpLlmProvider.defaultClient());
        }
        String path() { return "/v1beta/models/m-1:generateContent"; }
        String reply(String text) {
            return json(java.util.Map.of(
                    "candidates", java.util.List.of(java.util.Map.of("finishReason", "STOP",
                            "content", java.util.Map.of("parts", java.util.List.of(java.util.Map.of("text", text))))),
                    "usageMetadata", java.util.Map.of("promptTokenCount", 910, "candidatesTokenCount", 5,
                            "cachedContentTokenCount", 900)));
        }

        @Test void requestShape() throws Exception {
            stubReply(reply(GOOD));
            assertThat(ok(provider()).usage()).isEqualTo(new LlmUsage(910, 5, 900));
            LoggedRequest r = wm.findAll(anyRequestedFor(anyUrl())).get(0);
            assertThat(r.getHeader("x-goog-api-key")).isEqualTo("test-key");
            JsonNode b = sent();
            assertThat(b.path("systemInstruction").path("parts").get(0).path("text").asText()).isEqualTo("INSTRUCTIONS");
            assertThat(b.path("systemInstruction").path("parts").get(1).path("text").asText())
                    .startsWith("ORGANISATION CONTEXT");
            JsonNode schema = b.path("generationConfig").path("responseSchema");
            assertThat(b.path("generationConfig").path("responseMimeType").asText()).isEqualTo("application/json");
            assertThat(schema.path("type").asText()).isEqualTo("OBJECT");
            assertThat(schema.toString()).doesNotContain("additionalProperties");
            assertThat(schema.path("properties").path("findings").path("items").path("properties")
                    .path("category").path("type").asText()).isEqualTo("STRING");
        }

        @Test void safetyStopIsRefused() {
            stubReply("{\"candidates\":[{\"finishReason\":\"SAFETY\",\"content\":{\"parts\":[]}}]}");
            assertThat(failure(provider(), Duration.ofSeconds(5))).isEqualTo(LlmException.Kind.REFUSED);
        }

        @Test void blockedPromptIsRefused() {
            stubReply("{\"promptFeedback\":{\"blockReason\":\"OTHER\"}}");
            assertThat(failure(provider(), Duration.ofSeconds(5))).isEqualTo(LlmException.Kind.REFUSED);
        }
    }

    @Nested class OpenAi extends Common {
        LlmProvider provider(String key) {
            return new OpenAiCompatibleProvider(wm.baseUrl() + "/v1", key, 2048, HttpLlmProvider.defaultClient());
        }
        String path() { return "/v1/chat/completions"; }
        String reply(String text) {
            return json(java.util.Map.of(
                    "choices", java.util.List.of(java.util.Map.of("finish_reason", "stop",
                            "message", java.util.Map.of("role", "assistant", "content", text))),
                    "usage", java.util.Map.of("prompt_tokens", 910, "completion_tokens", 5,
                            "prompt_tokens_details", java.util.Map.of("cached_tokens", 900))));
        }

        @Test void requestShape() throws Exception {
            stubReply(reply(GOOD));
            assertThat(ok(provider()).usage()).isEqualTo(new LlmUsage(910, 5, 900));
            LoggedRequest r = wm.findAll(anyRequestedFor(anyUrl())).get(0);
            assertThat(r.getHeader("Authorization")).isEqualTo("Bearer test-key");
            JsonNode b = sent();
            assertThat(b.path("messages").get(0).path("role").asText()).isEqualTo("system");
            assertThat(b.path("messages").get(0).path("content").asText()).startsWith("INSTRUCTIONS\n\nORGANISATION");
            assertThat(b.path("messages").get(1).path("content").asText()).isEqualTo("MESSAGE");
            assertThat(b.path("response_format").path("json_schema").path("strict").asBoolean()).isTrue();
            assertThat(b.path("store").isBoolean() && !b.path("store").asBoolean()).as("store: false").isTrue();
        }

        @Test void refusalIsRefused() {
            stubReply("{\"choices\":[{\"finish_reason\":\"stop\",\"message\":{\"refusal\":\"no\",\"content\":null}}]}");
            assertThat(failure(provider(), Duration.ofSeconds(5))).isEqualTo(LlmException.Kind.REFUSED);
        }
    }
}
