package com.smtpproxy.ai.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static com.github.tomakehurst.wiremock.client.WireMock.*;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test plan AI-04, AI-05, AI-07: the whole gateway over HTTP, with WireMock standing in for the
 * management API (key checks), the Presidio analyzer and the Anthropic API.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@org.springframework.boot.test.autoconfigure.actuate.observability.AutoConfigureObservability
class InspectEndpointIntegrationTest {

    static final WireMockServer wm = start();
    static final ObjectMapper M = new ObjectMapper();
    static final String KEY = "smpk_acme_live";

    static WireMockServer start() {
        WireMockServer s = new WireMockServer(WireMockConfiguration.options().dynamicPort());
        s.start();
        return s;
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("ai.key-check-url", wm::baseUrl);
        r.add("ai.anthropic-base-url", wm::baseUrl);
        r.add("ai.max-message-bytes", () -> 20_000);
        r.add("AI_ANTHROPIC_API_KEY", () -> "test-provider-key");
        r.add("ai.redaction.presidio-url", wm::baseUrl);
        r.add("ai.redaction.timeout-seconds", () -> 1);
    }

    @LocalServerPort int port;
    final HttpClient http = HttpClient.newHttpClient();

    @AfterAll static void stop() { wm.stop(); }

    @BeforeEach
    void stubs() {
        wm.resetAll();
        wm.stubFor(get("/api/v1/customers/acme/key-check").withHeader("X-API-Key", equalTo(KEY))
                .willReturn(aResponse().withStatus(204)));
        wm.stubFor(get(urlMatching("/api/v1/customers/.*/key-check")).atPriority(10)
                .willReturn(aResponse().withStatus(403)));
        wm.stubFor(post("/analyze").atPriority(10).willReturn(okJson("[]")));
    }

    static String body(String direction, String checks, String eml) {
        return """
                {"direction":"%s","checks":%s,
                 "context":{"bec":{"vips":[{"name":"Dana Ruiz","title":"CEO","addresses":["dana@example.com"]}]}},
                 "features":{"vipDisplayNameSpoof":true},
                 "rawMessage":"%s"}""".formatted(direction, checks,
                Base64.getEncoder().encodeToString(eml.getBytes(StandardCharsets.UTF_8)));
    }

    static final String EML = "From: \"Dana Ruiz\" <dana.ruiz.ceo@gmail.test>\r\nSubject: quick favour\r\n\r\n"
            + "Are you at your desk? I need gift cards for a client today. Keep this between us.\r\n";

    HttpResponse<String> call(String tenant, String key, String json) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/v1/inspect"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json));
        if (tenant != null) b.header("X-Customer-Id", tenant);
        if (key != null) b.header("X-API-Key", key);
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    void stubClaude(String verdictJson) throws Exception {
        wm.stubFor(post("/v1/messages").willReturn(okJson(M.writeValueAsString(java.util.Map.of(
                "stop_reason", "end_turn",
                "content", java.util.List.of(java.util.Map.of("type", "text", "text", verdictJson)),
                "usage", java.util.Map.of("input_tokens", 50, "output_tokens", 20))))));
    }

    @Test
    void verdictEndToEnd() throws Exception {
        stubClaude("{\"findings\":[{\"category\":\"BEC_IMPERSONATION\",\"confidence\":0.93,\"severity\":\"HIGH\","
                + "\"reason\":\"Gift card request; sender claims to be the CEO from free mail\"}]}");
        HttpResponse<String> r = call("acme", KEY, body("INBOUND", "[\"BEC_IMPERSONATION\",\"BEC_PAYMENT_FRAUD\"]", EML));
        assertThat(r.statusCode()).isEqualTo(200);
        JsonNode j = M.readTree(r.body());
        assertThat(j.path("provider").asText()).isEqualTo("anthropic");
        assertThat(j.path("model").asText()).isEqualTo("claude-sonnet-5-5");
        assertThat(j.path("findings").get(0).path("category").asText()).isEqualTo("BEC_IMPERSONATION");

        JsonNode sent = M.readTree(wm.findAll(postRequestedFor(urlEqualTo("/v1/messages"))).get(0).getBodyAsString());
        assertThat(sent.path("system").get(1).path("text").asText()).contains("Dana Ruiz");
        assertThat(sent.path("messages").get(0).path("content").asText())
                .contains("gift cards").contains("\"vipDisplayNameSpoof\":true");
    }

    void tenant(String id, String usageJson) {
        wm.stubFor(get("/api/v1/customers/" + id + "/key-check").withHeader("X-API-Key", equalTo(KEY))
                .willReturn(aResponse().withStatus(204)));
        wm.stubFor(get("/api/v1/customers/" + id + "/ai-usage").withHeader("X-API-Key", equalTo(KEY))
                .willReturn(okJson(usageJson)));
        wm.stubFor(post("/api/v1/customers/" + id + "/ai-usage").withHeader("X-API-Key", equalTo(KEY))
                .willReturn(okJson(usageJson)));
    }

    @Test
    void budgetUsedUpOrNoAddOnIs402AndNeverReachesTheProvider() throws Exception {
        stubClaude("{\"findings\":[]}");
        tenant("spent", "{\"monthlyTokens\":1000,\"usedTokens\":1000}");
        tenant("noaddon", "{\"monthlyTokens\":null,\"usedTokens\":0}");
        String b = body("INBOUND", "[\"PHISHING\"]", EML);

        HttpResponse<String> spent = call("spent", KEY, b);
        assertThat(spent.statusCode()).isEqualTo(402);
        assertThat(spent.body()).contains("BUDGET_EXHAUSTED");
        HttpResponse<String> none = call("noaddon", KEY, b);
        assertThat(none.statusCode()).isEqualTo(402);
        assertThat(none.body()).contains("NO_AI_ADDON");
        wm.verify(0, postRequestedFor(urlEqualTo("/v1/messages")));
    }

    @Test
    void eachCallsTokensAreReportedWithTheTenantsKey() throws Exception {
        stubClaude("{\"findings\":[]}");
        tenant("metered", "{\"monthlyTokens\":100000,\"usedTokens\":10}");
        assertThat(call("metered", KEY, body("INBOUND", "[\"PHISHING\"]", EML)).statusCode()).isEqualTo(200);

        for (int i = 0; i < 50 && wm.findAll(postRequestedFor(urlEqualTo("/api/v1/customers/metered/ai-usage"))).isEmpty(); i++) {
            Thread.sleep(50);
        }
        var reports = wm.findAll(postRequestedFor(urlEqualTo("/api/v1/customers/metered/ai-usage")));
        assertThat(reports).hasSize(1);
        assertThat(reports.getFirst().getHeader("X-API-Key")).isEqualTo(KEY);
        assertThat(M.readTree(reports.getFirst().getBodyAsString()).path("inputTokens").asLong()).isEqualTo(50);
        assertThat(M.readTree(reports.getFirst().getBodyAsString()).path("outputTokens").asLong()).isEqualTo(20);

        String metrics = http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/actuator/prometheus"))
                .build(), HttpResponse.BodyHandlers.ofString()).body();
        assertThat(metrics).contains("smtp_ai_requests_total{provider=\"anthropic\",result=\"ok\"}")
                .contains("smtp_ai_tokens_total{tenant=\"metered\",type=\"input\"} 50.0")
                .contains("smtp_ai_latency_seconds_count{provider=\"anthropic\",result=\"ok\"}");
    }

    @Test
    void unauthenticatedCallsNeverReachTheProvider() throws Exception {
        stubClaude("{\"findings\":[]}");
        String b = body("INBOUND", "[\"PHISHING\"]", EML);
        assertThat(call(null, null, b).statusCode()).isEqualTo(401);
        assertThat(call("acme", null, b).statusCode()).isEqualTo(401);
        assertThat(call("acme", "smpk_wrong", b).statusCode()).isEqualTo(401);
        assertThat(call("globex", KEY, b).statusCode()).isEqualTo(401);     // acme's key for another tenant
        assertThat(call("../acme", KEY, b).statusCode()).isEqualTo(401);
        wm.verify(0, postRequestedFor(urlEqualTo("/v1/messages")));
    }

    @Test
    void managementApiDownIs503() throws Exception {
        wm.stubFor(get("/api/v1/customers/acme/key-check").atPriority(1).willReturn(aResponse().withStatus(502)));
        HttpResponse<String> r = call("acme", "smpk_other_uncached", body("INBOUND", "[\"PHISHING\"]", EML));
        assertThat(r.statusCode()).isEqualTo(503);
        assertThat(r.body()).contains("KEY_CHECK_UNAVAILABLE");
    }

    @Test
    void badRequests() throws Exception {
        assertThat(call("acme", KEY, body("INBOUND", "[\"SOURCE_CODE_LEAK\"]", EML)).statusCode()).isEqualTo(400);
        assertThat(call("acme", KEY, body("ANY", "[\"PHISHING\"]", EML)).statusCode()).isEqualTo(400);
        assertThat(call("acme", KEY, body("INBOUND", "[]", EML)).statusCode()).isEqualTo(400);
        assertThat(call("acme", KEY, body("INBOUND", "[\"NOT_A_CATEGORY\"]", EML)).statusCode()).isEqualTo(400);
        assertThat(call("acme", KEY, "{not json").statusCode()).isEqualTo(400);
        HttpResponse<String> big = call("acme", KEY, body("INBOUND", "[\"PHISHING\"]", EML + "x".repeat(30_000)));
        assertThat(big.statusCode()).isEqualTo(413);
        wm.verify(0, postRequestedFor(urlEqualTo("/v1/messages")));
    }

    @Test
    void providerFailuresMapToFailModeStatuses() throws Exception {
        String b = body("INBOUND", "[\"PHISHING\"]", EML);
        wm.stubFor(post("/v1/messages").willReturn(aResponse().withStatus(429).withHeader("retry-after", "12")));
        HttpResponse<String> r = call("acme", KEY, b);
        assertThat(r.statusCode()).isEqualTo(503);
        assertThat(r.headers().firstValue("Retry-After")).hasValue("12");
        assertThat(r.body()).contains("RATE_LIMITED");

        stubClaude("not json at all");
        r = call("acme", KEY, b);
        assertThat(r.statusCode()).isEqualTo(503);
        assertThat(r.body()).contains("INVALID_OUTPUT").doesNotContain("not json at all");
    }

    @Test
    void piiIsRedactedBeforeTheProviderSeesIt() throws Exception {
        stubClaude("{\"findings\":[]}");
        String eml = "From: ap@vendor.test\r\nSubject: new details\r\n\r\nOur new IBAN is GB82 WEST 1234 5698 7654 32.\r\n";
        // Presidio gets "new details\n\nOur new IBAN is GB82 …": the IBAN starts at 13 + 16.
        wm.stubFor(post("/analyze").atPriority(1).willReturn(okJson(
                "[{\"entity_type\":\"IBAN_CODE\",\"start\":29,\"end\":56,\"score\":1.0}]")));
        HttpResponse<String> r = call("acme", KEY, body("INBOUND", "[\"BEC_PAYMENT_FRAUD\"]", eml));
        assertThat(r.statusCode()).isEqualTo(200);

        JsonNode analyzed = M.readTree(wm.findAll(postRequestedFor(urlEqualTo("/analyze"))).get(0).getBodyAsString());
        assertThat(analyzed.path("text").asText()).isEqualTo("new details\n\nOur new IBAN is GB82 WEST 1234 5698 7654 32.");
        String sent = wm.findAll(postRequestedFor(urlEqualTo("/v1/messages"))).get(0).getBodyAsString();
        assertThat(sent).contains("Our new IBAN is <IBAN_CODE>.").doesNotContain("GB82").doesNotContain("5698");
    }

    @Test
    void presidioDownFailsTheCallAndNothingReachesTheProvider() throws Exception {
        stubClaude("{\"findings\":[]}");
        wm.stubFor(post("/analyze").atPriority(1).willReturn(aResponse().withStatus(500)));
        HttpResponse<String> r = call("acme", KEY, body("INBOUND", "[\"PHISHING\"]", EML));
        assertThat(r.statusCode()).isEqualTo(503);
        assertThat(r.body()).contains("REDACTION_UNAVAILABLE");

        wm.stubFor(post("/analyze").atPriority(1).willReturn(okJson("[]").withFixedDelay(2_000)));
        r = call("acme", KEY, body("INBOUND", "[\"PHISHING\"]", EML));
        assertThat(r.statusCode()).isEqualTo(503);
        assertThat(r.body()).contains("REDACTION_UNAVAILABLE");
        wm.verify(0, postRequestedFor(urlEqualTo("/v1/messages")));
    }

    @Test
    void requestCanTightenTheTokenCap() throws Exception {
        stubClaude("{\"findings\":[]}");
        String eml = "Subject: s\r\n\r\n" + "lorem ".repeat(3_000) + "TAIL-MARKER\r\n";
        String json = body("INBOUND", "[\"PHISHING\"]", eml).replace("\"rawMessage\"", "\"maxInputTokens\":100,\"rawMessage\"");
        assertThat(call("acme", KEY, json).statusCode()).isEqualTo(200);
        String sent = M.readTree(wm.findAll(postRequestedFor(urlEqualTo("/v1/messages"))).get(0).getBodyAsString())
                .path("messages").get(0).path("content").asText();
        assertThat(sent).contains("[body truncated]").doesNotContain("TAIL-MARKER");
        assertThat(sent.split("lorem", -1).length - 1).isLessThan(60);

        String bad = body("INBOUND", "[\"PHISHING\"]", eml).replace("\"rawMessage\"", "\"maxInputTokens\":0,\"rawMessage\"");
        assertThat(call("acme", KEY, bad).statusCode()).isEqualTo(400);
    }

    @Test
    void healthIsOpen() throws Exception {
        HttpResponse<String> r = http.send(HttpRequest.newBuilder(
                URI.create("http://localhost:" + port + "/actuator/health/readiness")).build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(r.statusCode()).isEqualTo(200);
    }
}
