package com.smtpproxy.scan;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.ScanRequest;
import com.smtpproxy.common.model.ScanResult;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static com.github.tomakehurst.wiremock.client.WireMock.*;
import static org.assertj.core.api.Assertions.assertThat;

class PresidioScanEngineTest {

    private static WireMockServer wireMock;
    private static final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();

    @BeforeAll
    static void startWireMock() {
        wireMock = new WireMockServer(WireMockConfiguration.wireMockConfig().dynamicPort());
        wireMock.start();
    }

    @AfterAll
    static void stopWireMock() {
        wireMock.stop();
    }

    @BeforeEach
    void resetStubs() {
        wireMock.resetAll();
    }

    @Test
    void cleanTextReturnsClean(@TempDir Path tmp) throws Exception {
        wireMock.stubFor(post(urlEqualTo("/analyze"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/json")
                        .withBody("[]")));

        Path file = createMessage(tmp, "This message has no PII.");
        PresidioScanEngine engine = new PresidioScanEngine(wireMock.baseUrl(), executor);
        ScanResult result = engine.scan(scanRequest(file)).get();

        assertThat(result).isInstanceOf(ScanResult.Clean.class);
    }

    @Test
    void piiDetectedFromPresidioResponse(@TempDir Path tmp) throws Exception {
        String responseBody = """
                [
                  {"entity_type": "PERSON", "start": 0, "end": 10, "score": 0.85},
                  {"entity_type": "CREDIT_CARD", "start": 20, "end": 39, "score": 0.95}
                ]
                """;

        wireMock.stubFor(post(urlEqualTo("/analyze"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/json")
                        .withBody(responseBody)));

        Path file = createMessage(tmp, "John Smith, card 4111-1111-1111-1111");
        PresidioScanEngine engine = new PresidioScanEngine(wireMock.baseUrl(), executor);
        ScanResult result = engine.scan(scanRequest(file)).get();

        assertThat(result).isInstanceOf(ScanResult.PiiDetected.class);
        ScanResult.PiiDetected pii = (ScanResult.PiiDetected) result;
        assertThat(pii.entityTypes()).containsExactly("PERSON", "CREDIT_CARD");
        assertThat(pii.maxConfidence()).isEqualTo(0.95);
    }

    @Test
    void usSsnDetectedWhenPresidioMissesIt(@TempDir Path tmp) throws Exception {
        wireMock.stubFor(post(urlEqualTo("/analyze"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/json")
                        .withBody("[]")));

        Path file = createMessage(tmp, "Employee SSN 123-45-6789 requires review.");
        PresidioScanEngine engine = new PresidioScanEngine(wireMock.baseUrl(), executor);
        ScanResult result = engine.scan(scanRequest(file)).get();

        assertThat(result).isInstanceOf(ScanResult.PiiDetected.class);
        ScanResult.PiiDetected pii = (ScanResult.PiiDetected) result;
        assertThat(pii.entityTypes()).containsExactly("US_SSN");
        assertThat(pii.maxConfidence()).isEqualTo(0.95);
    }

    @Test
    void serverErrorReturnsEngineFailed(@TempDir Path tmp) throws Exception {
        wireMock.stubFor(post(urlEqualTo("/analyze"))
                .willReturn(aResponse().withStatus(500).withBody("Internal error")));

        Path file = createMessage(tmp, "Some text.");
        PresidioScanEngine engine = new PresidioScanEngine(wireMock.baseUrl(), executor);
        ScanResult result = engine.scan(scanRequest(file)).get();

        assertThat(result).isInstanceOf(ScanResult.EngineFailed.class);
    }

    @Test
    void emptyBodyStillCallsPresidioAndReturnsClean(@TempDir Path tmp) throws Exception {
        wireMock.stubFor(post(urlEqualTo("/analyze"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/json")
                        .withBody("[]")));

        Path file = createMessage(tmp, "");
        PresidioScanEngine engine = new PresidioScanEngine(wireMock.baseUrl(), executor);
        ScanResult result = engine.scan(scanRequest(file)).get();

        assertThat(result).isInstanceOf(ScanResult.Clean.class);
    }

    @Test
    void policyEntitiesAndThresholdAreSentToPresidio(@TempDir Path tmp) throws Exception {
        wireMock.stubFor(post(urlEqualTo("/analyze")).willReturn(okJson("[]")));

        Path file = createMessage(tmp, "Card 4111-1111-1111-1111");
        PresidioScanEngine engine = new PresidioScanEngine(wireMock.baseUrl(), executor);
        engine.scan(scanRequest(file).withScanning(
                presidio(List.of("CREDIT_CARD", "US_SSN"), 0.6))).get();

        wireMock.verify(postRequestedFor(urlEqualTo("/analyze"))
                .withRequestBody(equalToJson("""
                        {"language": "en", "entities": ["CREDIT_CARD", "US_SSN"], "score_threshold": 0.6}
                        """, true, true)));
    }

    @Test
    void noPolicyFilterSendsNoEntitiesOrThreshold(@TempDir Path tmp) throws Exception {
        wireMock.stubFor(post(urlEqualTo("/analyze")).willReturn(okJson("[]")));

        Path file = createMessage(tmp, "Some text.");
        PresidioScanEngine engine = new PresidioScanEngine(wireMock.baseUrl(), executor);
        engine.scan(scanRequest(file).withScanning(presidio(List.of(), 0.0))).get();
        engine.scan(scanRequest(file)).get();

        wireMock.verify(2, postRequestedFor(urlEqualTo("/analyze"))
                .withRequestBody(notContaining("entities"))
                .withRequestBody(notContaining("score_threshold")));
    }

    @Test
    void responseIsFilteredByPolicyEvenIfAnalyzerIgnoresIt(@TempDir Path tmp) throws Exception {
        // An analyzer that ignores the filter: returns a type not asked for and a low score.
        wireMock.stubFor(post(urlEqualTo("/analyze")).willReturn(okJson("""
                [
                  {"entity_type": "PERSON", "start": 0, "end": 10, "score": 0.99},
                  {"entity_type": "CREDIT_CARD", "start": 20, "end": 39, "score": 0.4},
                  {"entity_type": "CREDIT_CARD", "start": 40, "end": 59, "score": 0.8}
                ]
                """)));

        Path file = createMessage(tmp, "John Smith, card 4111-1111-1111-1111");
        PresidioScanEngine engine = new PresidioScanEngine(wireMock.baseUrl(), executor);
        ScanResult result = engine.scan(scanRequest(file).withScanning(
                presidio(List.of("CREDIT_CARD"), 0.6))).get();

        assertThat(result).isInstanceOf(ScanResult.PiiDetected.class);
        ScanResult.PiiDetected pii = (ScanResult.PiiDetected) result;
        assertThat(pii.entityTypes()).containsExactly("CREDIT_CARD");
        assertThat(pii.maxConfidence()).isEqualTo(0.8);
    }

    @Test
    void localSsnFallbackRespectsEntityFilter(@TempDir Path tmp) throws Exception {
        wireMock.stubFor(post(urlEqualTo("/analyze")).willReturn(okJson("[]")));

        Path file = createMessage(tmp, "Employee SSN 123-45-6789 requires review.");
        PresidioScanEngine engine = new PresidioScanEngine(wireMock.baseUrl(), executor);

        assertThat(engine.scan(scanRequest(file).withScanning(
                presidio(List.of("CREDIT_CARD"), 0.0))).get())
                .isInstanceOf(ScanResult.Clean.class);
        assertThat(engine.scan(scanRequest(file).withScanning(
                presidio(List.of("US_SSN"), 0.6))).get())
                .isInstanceOf(ScanResult.PiiDetected.class);
    }

    private static CustomerPolicy.ScanningConfig presidio(List<String> entities, double threshold) {
        return new CustomerPolicy.ScanningConfig(null,
                new CustomerPolicy.PresidioConfig(true, entities, threshold, Duration.ofSeconds(5)),
                null, null);
    }

    private static Path createMessage(Path dir, String body) throws Exception {
        Path file = dir.resolve("test.eml");
        Files.writeString(file, "Subject: Test\r\n\r\n" + body);
        return file;
    }

    private static ScanRequest scanRequest(Path dataFile) {
        EmailEnvelope envelope = new EmailEnvelope(
                "test-customer", com.smtpproxy.common.model.MailDirection.INBOUND,
                "sender@test.com", List.of("rcpt@test.com"),
                "<test@msg>", 100, Instant.now());
        return new ScanRequest(envelope, dataFile);
    }
}
