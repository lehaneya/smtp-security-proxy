package com.smtpproxy.scan;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import com.smtpproxy.common.ai.AiCategory;
import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.model.ScanRequest;
import com.smtpproxy.common.model.ScanResult;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static com.github.tomakehurst.wiremock.client.WireMock.*;
import static org.assertj.core.api.Assertions.assertThat;

class AiScanEngineTest {

    private static WireMockServer wireMock;
    private static final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @TempDir
    Path tmp;

    @BeforeAll
    static void start() {
        wireMock = new WireMockServer(WireMockConfiguration.wireMockConfig().dynamicPort());
        wireMock.start();
    }

    @AfterAll
    static void stop() {
        wireMock.stop();
    }

    @BeforeEach
    void reset() {
        wireMock.resetAll();
    }

    private static final String SPOOF = """
            From: "Dana Ruiz" <dana.ruiz.ceo@gmail.com>
            To: ap@acme.test
            Subject: Urgent
            Content-Type: multipart/mixed; boundary=b

            --b
            Content-Type: text/plain

            Buy 5 Apple gift cards and send me the codes. Keep it quiet.
            --b
            Content-Type: application/pdf
            Content-Disposition: attachment; filename=a.pdf

            JVBERi0xLjQK
            --b--
            """;

    private ScanRequest request(String message, MailDirection direction, CustomerPolicy.AiConfig.FailMode mode,
                                Duration timeout) throws Exception {
        Path file = tmp.resolve("m-" + System.nanoTime() + ".eml");
        Files.writeString(file, message.replace("\n", "\r\n"));
        var ai = new CustomerPolicy.AiConfig(true, timeout, mode,
                new CustomerPolicy.AiChecks(
                        List.of(AiCategory.BEC_PAYMENT_FRAUD, AiCategory.BEC_IMPERSONATION, AiCategory.BEC_DATA_REQUEST),
                        List.of(AiCategory.BEC_ACCOUNT_TAKEOVER)),
                new CustomerPolicy.BecContext(
                        List.of(new CustomerPolicy.BecVip("Dana Ruiz", "CEO", List.of("dana.ruiz@acme.test"))),
                        List.of("acme-supplies.com"), List.of("ap@acme.test")),
                3000);
        var envelope = new EmailEnvelope("acme", direction, "x@y.test", List.of("ap@acme.test"),
                "<1@x>", 100L, Instant.now());
        return new ScanRequest(envelope, file,
                new CustomerPolicy.ScanningConfig(null, null, null, null, ai),
                new CustomerPolicy.DomainsConfig(List.of("acme.test"), null));
    }

    private AiScanEngine engine(String url) {
        return new AiScanEngine(url, "smpk_test", Duration.ofSeconds(30), java.util.Set.of("mx.acme.test"), executor);
    }

    @Test
    void sendsReducedMessageContextAndFeaturesWithTheTenantKey() throws Exception {
        wireMock.stubFor(post(urlEqualTo("/v1/inspect")).willReturn(okJson("""
                {"provider":"anthropic","model":"m","findings":[
                  {"category":"BEC_IMPERSONATION","confidence":0.93,"severity":"HIGH",
                   "reason":"Gift card request; sender claims to be the CEO"},
                  {"category":"BEC_IMPERSONATION","confidence":0.5,"severity":"LOW","reason":"dup"},
                  {"category":"PHISHING","confidence":0.9,"severity":"HIGH","reason":"not enabled"},
                  {"category":"NOT_A_CATEGORY","confidence":0.9,"severity":"HIGH","reason":"?"}]}""")));

        ScanResult r = engine(wireMock.baseUrl() + "/").scan(
                request(SPOOF, MailDirection.INBOUND, null, null)).get();

        assertThat(r).isInstanceOf(ScanResult.AiFinding.class);
        var findings = ((ScanResult.AiFinding) r).findings();
        assertThat(findings).hasSize(1);
        assertThat(findings.getFirst().category()).isEqualTo(AiCategory.BEC_IMPERSONATION);
        assertThat(findings.getFirst().confidence()).isEqualTo(0.93);

        var sent = wireMock.getAllServeEvents().getFirst().getRequest();
        assertThat(sent.getHeader("X-Customer-Id")).isEqualTo("acme");
        assertThat(sent.getHeader("X-API-Key")).isEqualTo("smpk_test");
        JsonNode body = MAPPER.readTree(sent.getBodyAsString());
        assertThat(body.path("direction").asText()).isEqualTo("INBOUND");
        assertThat(body.path("checks")).hasSize(3);
        assertThat(body.path("maxInputTokens").asInt()).isEqualTo(3000);
        assertThat(body.at("/context/bec/vips/0/name").asText()).isEqualTo("Dana Ruiz");
        assertThat(body.at("/context/bec/knownVendors/0").asText()).isEqualTo("acme-supplies.com");
        assertThat(body.at("/features/vipDisplayNameSpoof/vip").asText()).isEqualTo("Dana Ruiz");
        assertThat(body.at("/features/paymentKeywords/0").asText()).isEqualTo("GIFT_CARD");
        String raw = new String(Base64.getDecoder().decode(body.path("rawMessage").asText()), StandardCharsets.UTF_8);
        assertThat(raw).contains("Subject: Urgent").contains("gift cards").doesNotContain("JVBERi0");
    }

    @Test
    void contextCarriesOnlyTheSetFields() {
        var bare = new CustomerPolicy.AiConfig(true, null, null, null, null, null);
        assertThat(AiScanEngine.context(bare).fieldNames()).toIterable().containsExactly("bec");
        var full = new CustomerPolicy.AiConfig(true, null, null, null, null, null, List.of("Falcon"), null,
                "No hype.", List.of("SLA 99.9%"), List.of("Pro $49"));
        JsonNode c = AiScanEngine.context(full);
        assertThat(c.fieldNames()).toIterable()
                .containsExactly("bec", "proprietaryTerms", "brandVoice", "facts", "approvedPricing");
        assertThat(c.path("brandVoice").asText()).isEqualTo("No hype.");
    }

    @Test
    void noFindingsIsClean() throws Exception {
        wireMock.stubFor(post(urlEqualTo("/v1/inspect")).willReturn(okJson("{\"findings\":[]}")));
        assertThat(engine(wireMock.baseUrl()).scan(request("From: a@b.test\n\nhello\n",
                MailDirection.OUTBOUND, null, null)).get()).isInstanceOf(ScanResult.Clean.class);
        JsonNode body = MAPPER.readTree(wireMock.getAllServeEvents().getFirst().getRequest().getBodyAsString());
        assertThat(body.path("checks").get(0).asText()).isEqualTo("BEC_ACCOUNT_TAKEOVER");
    }

    @Test
    void gatewayErrorFailsOpenAsUnscanned() throws Exception {
        wireMock.stubFor(post(urlEqualTo("/v1/inspect")).willReturn(aResponse().withStatus(503)
                .withHeader("Content-Type", "application/json").withBody("{\"error\":\"PROVIDER_ERROR\"}")));
        ScanResult r = engine(wireMock.baseUrl()).scan(request("From: a@b.test\n\nhello\n",
                MailDirection.INBOUND, CustomerPolicy.AiConfig.FailMode.OPEN, null)).get();
        assertThat(r).isEqualTo(new ScanResult.Unscanned("ai", "gateway HTTP 503 PROVIDER_ERROR"));
    }

    @Test
    void gatewayErrorFailsClosedAsSuspicious() throws Exception {
        wireMock.stubFor(post(urlEqualTo("/v1/inspect")).willReturn(aResponse().withStatus(401)));
        ScanResult r = engine(wireMock.baseUrl()).scan(request(SPOOF,
                MailDirection.INBOUND, CustomerPolicy.AiConfig.FailMode.CLOSED, null)).get();
        assertThat(r).isInstanceOf(ScanResult.SuspiciousContent.class);
        assertThat(((ScanResult.SuspiciousContent) r).reason()).contains("HTTP 401");
    }

    @Test
    void vipSpoofSurvivesAnOpenFailureAsATagTierFinding() throws Exception {
        ScanResult r = engine("").scan(request(SPOOF, MailDirection.INBOUND, null, null)).get();
        assertThat(r).isInstanceOf(ScanResult.AiFinding.class);
        var f = ((ScanResult.AiFinding) r).findings().getFirst();
        assertThat(f.category()).isEqualTo(AiCategory.BEC_IMPERSONATION);
        assertThat(f.confidence()).isEqualTo(AiScanEngine.PRE_CHECK_CONFIDENCE);
        assertThat(f.reason()).contains("Dana Ruiz").contains("AI unavailable");
    }

    @Test
    void slowGatewayTimesOutWithinThePolicyTimeout() throws Exception {
        wireMock.stubFor(post(urlEqualTo("/v1/inspect")).willReturn(okJson("{\"findings\":[]}")
                .withFixedDelay(3000)));
        long start = System.nanoTime();
        ScanResult r = engine(wireMock.baseUrl()).scan(request("From: a@b.test\n\nhello\n",
                MailDirection.INBOUND, null, Duration.ofSeconds(1))).get();
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofMillis(2500));
        assertThat(r).isEqualTo(new ScanResult.Unscanned("ai", "gateway timed out"));
    }

    @Test
    void reasonsAreOneLineAndCapped() throws Exception {
        String longReason = "line one\\nline two " + "x".repeat(300);
        wireMock.stubFor(post(urlEqualTo("/v1/inspect")).willReturn(okJson(
                "{\"findings\":[{\"category\":\"BEC_PAYMENT_FRAUD\",\"confidence\":1.7,\"severity\":\"??\",\"reason\":\""
                        + longReason + "\"}]}")));
        var f = ((ScanResult.AiFinding) engine(wireMock.baseUrl()).scan(request("From: a@b.test\n\nhi\n",
                MailDirection.INBOUND, null, null)).get()).findings().getFirst();
        assertThat(f.reason()).startsWith("line one line two").hasSize(200);
        assertThat(f.confidence()).isEqualTo(1.0);
    }
}
