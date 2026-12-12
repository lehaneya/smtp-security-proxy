package com.smtpproxy.scan;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import com.github.tomakehurst.wiremock.verification.LoggedRequest;
import com.smtpproxy.common.ai.AiCategory;
import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.model.ScanRequest;
import com.smtpproxy.common.model.ScanResult;
import com.smtpproxy.scan.ai.SenderHistory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static com.github.tomakehurst.wiremock.client.WireMock.*;
import static org.assertj.core.api.Assertions.assertThat;

/** The AI engine with sender history (#96): what it asks, what it tells the model, what it records. */
class AiScanEngineSenderHistoryTest {

    private static WireMockServer wireMock;
    private static final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String HISTORY = "/api/v1/customers/acme/sender-history";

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
        wireMock.stubFor(post(urlEqualTo(HISTORY + "/observations")).willReturn(aResponse().withStatus(204)));
    }

    private static final String VENDOR_INVOICE = """
            From: "Acme Supplies Billing" <billing@acme-supplies.com>
            Reply-To: billing@acme-pay.net
            To: ap@acme.test
            Subject: Invoice 4411

            Please pay invoice 4411 to our new account, IBAN GB82 WEST 1234 5698 7654 32.
            """;

    private ScanRequest request(String message, MailDirection direction, List<AiCategory> outboundChecks,
                                List<String> recipients, String envelopeSender) throws Exception {
        Path file = tmp.resolve("m-" + System.nanoTime() + ".eml");
        Files.writeString(file, message.replace("\n", "\r\n"));
        var ai = new CustomerPolicy.AiConfig(true, Duration.ofSeconds(5), null,
                new CustomerPolicy.AiChecks(List.of(AiCategory.BEC_PAYMENT_FRAUD), outboundChecks),
                new CustomerPolicy.BecContext(List.of(), List.of("acme-supplies.com"), List.of()),
                null, null, null, null, null, null, true);
        var envelope = new EmailEnvelope("acme", direction, envelopeSender, recipients, "<1@x>", 100L, Instant.now());
        return new ScanRequest(envelope, file, new CustomerPolicy.ScanningConfig(null, null, null, null, ai),
                new CustomerPolicy.DomainsConfig(List.of("acme.test"), null));
    }

    private AiScanEngine engine() {
        SenderHistory history = new SenderHistory(URI.create(wireMock.baseUrl() + HISTORY), "smpk_test",
                HttpClient.newHttpClient());
        return new AiScanEngine(wireMock.baseUrl(), "smpk_test", Duration.ofSeconds(30), Set.of(), executor,
                HttpClient.newHttpClient(), history);
    }

    private void gatewayFinds(String findingsJson) {
        wireMock.stubFor(post(urlEqualTo("/v1/inspect")).willReturn(okJson(
                "{\"provider\":\"p\",\"model\":\"m\",\"findings\":" + findingsJson + "}")));
    }

    private static JsonNode body(String path) throws Exception {
        List<LoggedRequest> reqs = wireMock.findAll(postRequestedFor(urlEqualTo(path)));
        assertThat(reqs).as(path).hasSize(1);
        return MAPPER.readTree(reqs.getFirst().getBodyAsString());
    }

    private static int count(String path) {
        return wireMock.findAll(postRequestedFor(urlEqualTo(path))).size();
    }

    @Test
    void historyAnswersBecomeFeaturesAndOnlyTheFingerprintIsSent() throws Exception {
        wireMock.stubFor(post(urlEqualTo(HISTORY + "/lookup")).willReturn(okJson("""
                {"learning":false,"contactKnown":false,"senderDomainKnown":true,"replyToDomainKnown":false,
                 "vendorPayment":"CHANGED"}""")));
        gatewayFinds("[]");

        engine().scan(request(VENDOR_INVOICE, MailDirection.INBOUND, List.of(), List.of("ap@acme.test"), "b@x")).get();

        JsonNode lookup = body(HISTORY + "/lookup");
        assertThat(lookup.path("sender").asText()).isEqualTo("billing@acme-supplies.com");
        assertThat(lookup.path("recipients").get(0).asText()).isEqualTo("ap@acme.test");
        assertThat(lookup.path("senderDomain").asText()).isEqualTo("acme-supplies.com");
        assertThat(lookup.path("replyToDomain").asText()).isEqualTo("acme-pay.net");
        assertThat(lookup.path("vendor").asText()).isEqualTo("acme-supplies.com");
        assertThat(lookup.path("payment").get(0).asText()).isEqualTo("IBAN:GB:5432");
        assertThat(lookup.toString()).doesNotContain("WEST").doesNotContain("98765");
        assertThat(wireMock.findAll(postRequestedFor(urlEqualTo(HISTORY + "/lookup"))).getFirst()
                .getHeader("X-API-Key")).isEqualTo("smpk_test");

        JsonNode features = body("/v1/inspect").path("features");
        assertThat(features.path("firstContactWithRecipients").asBoolean()).isTrue();
        assertThat(features.path("senderDomainFirstSeen").asBoolean(true)).isFalse();
        assertThat(features.path("replyToDomainFirstSeen").asBoolean()).isTrue();
        assertThat(features.at("/vendorPaymentDetails/vendor").asText()).isEqualTo("acme-supplies.com");
        assertThat(features.at("/vendorPaymentDetails/status").asText()).isEqualTo("CHANGED");
    }

    @Test
    void whileLearningNeverSeenIsLeftOut() throws Exception {
        wireMock.stubFor(post(urlEqualTo(HISTORY + "/lookup")).willReturn(okJson("""
                {"learning":true,"contactKnown":false,"senderDomainKnown":true,"replyToDomainKnown":false}""")));
        gatewayFinds("[]");

        engine().scan(request(VENDOR_INVOICE, MailDirection.INBOUND, List.of(), List.of("ap@acme.test"), "b@x")).get();

        JsonNode features = body("/v1/inspect").path("features");
        assertThat(features.has("firstContactWithRecipients")).isFalse();
        assertThat(features.has("replyToDomainFirstSeen")).isFalse();
        assertThat(features.path("senderDomainFirstSeen").asBoolean(true)).isFalse();
        assertThat(features.has("vendorPaymentDetails")).isFalse();
    }

    @Test
    void aFailedLookupStillInspectsWithoutHistoryFeatures() throws Exception {
        wireMock.stubFor(post(urlEqualTo(HISTORY + "/lookup")).willReturn(aResponse().withStatus(500)));
        gatewayFinds("[]");

        ScanResult r = engine().scan(request(VENDOR_INVOICE, MailDirection.INBOUND, List.of(),
                List.of("ap@acme.test"), "b@x")).get();

        assertThat(r).isInstanceOf(ScanResult.Clean.class);
        JsonNode features = body("/v1/inspect").path("features");
        assertThat(features.has("firstContactWithRecipients")).isFalse();
        assertThat(features.path("knownVendorSender").asText()).isEqualTo("acme-supplies.com");
    }

    @Test
    void aCleanMessageIsRecordedOnlyOnceDelivered() throws Exception {
        wireMock.stubFor(post(urlEqualTo(HISTORY + "/lookup")).willReturn(okJson("{\"learning\":true,\"contactKnown\":false}")));
        gatewayFinds("[]");
        AiScanEngine engine = engine();

        ScanRequest delivered = request(VENDOR_INVOICE, MailDirection.INBOUND, List.of(), List.of("ap@acme.test"), "b@x");
        engine.scan(delivered).get();
        engine.finished(delivered, true);
        ScanRequest quarantined = request(VENDOR_INVOICE, MailDirection.INBOUND, List.of(), List.of("ap@acme.test"), "b@x");
        engine.scan(quarantined).get();
        engine.finished(quarantined, false);

        awaitCount(HISTORY + "/observations", 1);
        JsonNode o = body(HISTORY + "/observations");
        assertThat(o.path("external").get(0).asText()).isEqualTo("billing@acme-supplies.com");
        assertThat(o.path("internal").get(0).asText()).isEqualTo("ap@acme.test");
        assertThat(o.path("domains")).extracting(JsonNode::asText).containsExactly("acme-supplies.com", "acme-pay.net");
        assertThat(o.path("vendor").asText()).isEqualTo("acme-supplies.com");
        assertThat(o.path("payment").get(0).asText()).isEqualTo("IBAN:GB:5432");
    }

    @Test
    void aMessageWithAnAiFindingIsNeverRecorded() throws Exception {
        wireMock.stubFor(post(urlEqualTo(HISTORY + "/lookup")).willReturn(okJson("{\"learning\":true,\"contactKnown\":false}")));
        gatewayFinds("[{\"category\":\"BEC_PAYMENT_FRAUD\",\"confidence\":0.6,\"severity\":\"MEDIUM\",\"reason\":\"r\"}]");
        AiScanEngine engine = engine();

        ScanRequest req = request(VENDOR_INVOICE, MailDirection.INBOUND, List.of(), List.of("ap@acme.test"), "b@x");
        engine.scan(req).get();
        engine.finished(req, true);   // tagged and delivered

        Thread.sleep(300);
        assertThat(count(HISTORY + "/observations")).isZero();
    }

    @Test
    void outboundWithoutChecksOnlyRecordsTheExternalRecipients() throws Exception {
        String reply = """
                From: Pat <pat@acme.test>
                To: billing@acme-supplies.com, friend@gmail.com, colleague@acme.test
                Subject: Re: invoice

                Thanks, paid.
                """;
        AiScanEngine engine = engine();
        ScanRequest req = request(reply, MailDirection.OUTBOUND, List.of(),
                List.of("billing@acme-supplies.com", "friend@gmail.com", "colleague@acme.test"), "pat@acme.test");

        assertThat(engine.scan(req).get()).isInstanceOf(ScanResult.Clean.class);
        engine.finished(req, true);

        awaitCount(HISTORY + "/observations", 1);
        assertThat(count("/v1/inspect")).isZero();
        assertThat(count(HISTORY + "/lookup")).isZero();
        JsonNode o = body(HISTORY + "/observations");
        assertThat(o.path("external")).extracting(JsonNode::asText)
                .containsExactly("billing@acme-supplies.com", "friend@gmail.com");
        assertThat(o.path("internal")).extracting(JsonNode::asText).containsExactly("pat@acme.test");
        assertThat(o.path("domains")).extracting(JsonNode::asText).containsExactly("acme-supplies.com");
    }

    @Test
    void historyOffMeansNoCallsAtAll() throws Exception {
        gatewayFinds("[]");
        Path file = tmp.resolve("off.eml");
        Files.writeString(file, VENDOR_INVOICE.replace("\n", "\r\n"));
        var ai = new CustomerPolicy.AiConfig(true, null, null,
                new CustomerPolicy.AiChecks(List.of(AiCategory.BEC_PAYMENT_FRAUD), null),
                new CustomerPolicy.BecContext(null, List.of("acme-supplies.com"), null), null);
        var req = new ScanRequest(new EmailEnvelope("acme", MailDirection.INBOUND, "b@x", List.of("ap@acme.test"),
                "<1@x>", 100L, Instant.now()), file, new CustomerPolicy.ScanningConfig(null, null, null, null, ai),
                new CustomerPolicy.DomainsConfig(List.of("acme.test"), null));
        AiScanEngine engine = engine();

        engine.scan(req).get();
        engine.finished(req, true);

        Thread.sleep(200);
        assertThat(count(HISTORY + "/lookup") + count(HISTORY + "/observations")).isZero();
        assertThat(count("/v1/inspect")).isEqualTo(1);
    }

    private static void awaitCount(String path, int n) throws InterruptedException {
        for (int i = 0; i < 100 && count(path) < n; i++) Thread.sleep(30);
    }
}
