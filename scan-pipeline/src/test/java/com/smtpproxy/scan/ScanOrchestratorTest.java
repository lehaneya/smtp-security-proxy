package com.smtpproxy.scan;

import com.smtpproxy.common.engine.ScanEngine;
import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.ScanRequest;
import com.smtpproxy.common.model.ScanResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CompletableFuture;

import static org.assertj.core.api.Assertions.assertThat;

class ScanOrchestratorTest {

    @Test
    void allCleanEnginesReturnCleanResults(@TempDir Path tmp) throws Exception {
        Path dataFile = createTestMessage(tmp, "Hello, this is clean.");

        ScanEngine clean1 = stubEngine("engine1", new ScanResult.Clean("engine1"));
        ScanEngine clean2 = stubEngine("engine2", new ScanResult.Clean("engine2"));

        ScanOrchestrator orchestrator = new ScanOrchestrator(
                List.of(clean1, clean2), Duration.ofSeconds(5));

        List<ScanResult> results = orchestrator.scan(scanRequest(dataFile));

        assertThat(results).hasSize(2);
        assertThat(results).allMatch(r -> r instanceof ScanResult.Clean);
    }

    @Test
    void mixedResultsPreserved(@TempDir Path tmp) throws Exception {
        Path dataFile = createTestMessage(tmp, "Has malware.");

        ScanEngine clean = stubEngine("clean",
                new ScanResult.Clean("clean"));
        ScanEngine threat = stubEngine("av",
                new ScanResult.MalwareFound("av", "EICAR-Test"));

        ScanOrchestrator orchestrator = new ScanOrchestrator(
                List.of(clean, threat), Duration.ofSeconds(5));

        List<ScanResult> results = orchestrator.scan(scanRequest(dataFile));

        assertThat(results).hasSize(2);
        assertThat(results).anyMatch(r -> r instanceof ScanResult.Clean);
        assertThat(results).anyMatch(r -> r instanceof ScanResult.MalwareFound mf
                && "EICAR-Test".equals(mf.signature()));
    }

    @Test
    void timedOutEngineReturnsEngineFailed(@TempDir Path tmp) throws Exception {
        Path dataFile = createTestMessage(tmp, "Slow scan.");

        ScanEngine slow = new ScanEngine() {
            @Override public String engineName() { return "slow"; }
            @Override public CompletableFuture<ScanResult> scan(ScanRequest request) {
                return CompletableFuture.supplyAsync(() -> {
                    try { Thread.sleep(5000); } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    return new ScanResult.Clean("slow");
                });
            }
        };

        ScanOrchestrator orchestrator = new ScanOrchestrator(
                List.of(slow), Duration.ofMillis(100));

        List<ScanResult> results = orchestrator.scan(scanRequest(dataFile));

        assertThat(results).hasSize(1);
        assertThat(results.getFirst()).isInstanceOf(ScanResult.EngineFailed.class);
    }

    @Test
    void failingEngineReturnsEngineFailed(@TempDir Path tmp) throws Exception {
        Path dataFile = createTestMessage(tmp, "Error scan.");

        ScanEngine failing = new ScanEngine() {
            @Override public String engineName() { return "broken"; }
            @Override public CompletableFuture<ScanResult> scan(ScanRequest request) {
                return CompletableFuture.failedFuture(new RuntimeException("Connection refused"));
            }
        };

        ScanOrchestrator orchestrator = new ScanOrchestrator(
                List.of(failing), Duration.ofSeconds(5));

        List<ScanResult> results = orchestrator.scan(scanRequest(dataFile));

        assertThat(results).hasSize(1);
        assertThat(results.getFirst()).isInstanceOf(ScanResult.EngineFailed.class);
    }

    @Test
    void emptyEngineListReturnsEmptyResults(@TempDir Path tmp) throws Exception {
        Path dataFile = createTestMessage(tmp, "No engines.");

        ScanOrchestrator orchestrator = new ScanOrchestrator(
                List.of(), Duration.ofSeconds(5));

        List<ScanResult> results = orchestrator.scan(scanRequest(dataFile));
        assertThat(results).isEmpty();
    }

    @Test
    void piiDetectedResultPreservesEntities(@TempDir Path tmp) throws Exception {
        Path dataFile = createTestMessage(tmp, "John Smith, SSN 123-45-6789");

        ScanEngine pii = stubEngine("presidio",
                new ScanResult.PiiDetected("presidio",
                        List.of("PERSON", "US_SSN"), 0.95));

        ScanOrchestrator orchestrator = new ScanOrchestrator(
                List.of(pii), Duration.ofSeconds(5));

        List<ScanResult> results = orchestrator.scan(scanRequest(dataFile));

        assertThat(results).hasSize(1);
        ScanResult.PiiDetected detected = (ScanResult.PiiDetected) results.getFirst();
        assertThat(detected.entityTypes()).containsExactly("PERSON", "US_SSN");
        assertThat(detected.maxConfidence()).isEqualTo(0.95);
    }

    @Test
    void policyDisabledEnginesAreNotRun(@TempDir Path tmp) throws Exception {
        Path dataFile = createTestMessage(tmp, "Plain text.");

        // clamav and presidio are disabled and unreachable; they must not fail the message closed
        ScanEngine clamav = stubEngine("clamav",
                new ScanResult.EngineFailed("clamav", "Connection refused"));
        ScanEngine presidio = stubEngine("presidio",
                new ScanResult.EngineFailed("presidio", "Connection refused"));
        ScanEngine tika = stubEngine("tika", new ScanResult.Clean("tika"));

        ScanOrchestrator orchestrator = new ScanOrchestrator(
                List.of(clamav, presidio, tika), Duration.ofSeconds(5));

        List<ScanResult> results = orchestrator.scan(scanRequest(dataFile), scanning(false, false, true));

        assertThat(results).containsExactly(new ScanResult.Clean("tika"));
    }

    @Test
    void policyEnabledEnginesAndUnknownEnginesRun(@TempDir Path tmp) throws Exception {
        Path dataFile = createTestMessage(tmp, "Plain text.");

        ScanEngine clamav = stubEngine("clamav", new ScanResult.Clean("clamav"));
        ScanEngine custom = stubEngine("custom", new ScanResult.Clean("custom"));
        ScanEngine tika = stubEngine("tika", new ScanResult.Clean("tika"));

        ScanOrchestrator orchestrator = new ScanOrchestrator(
                List.of(clamav, custom, tika), Duration.ofSeconds(5));

        List<ScanResult> results = orchestrator.scan(scanRequest(dataFile), scanning(true, false, false));

        assertThat(results).extracting(ScanResult::engineName).containsExactlyInAnyOrder("clamav", "custom");
    }

    @Test
    void policyScanningSettingsReachTheEngines(@TempDir Path tmp) throws Exception {
        Path dataFile = createTestMessage(tmp, "Plain text.");
        java.util.concurrent.atomic.AtomicReference<CustomerPolicy.ScanningConfig> seen =
                new java.util.concurrent.atomic.AtomicReference<>();
        ScanEngine tika = new ScanEngine() {
            @Override public String engineName() { return "tika"; }
            @Override public CompletableFuture<ScanResult> scan(ScanRequest request) {
                seen.set(request.scanning());
                return CompletableFuture.completedFuture(new ScanResult.Clean("tika"));
            }
        };
        CustomerPolicy.ScanningConfig scanning = scanning(false, false, true);

        new ScanOrchestrator(List.of(tika), Duration.ofSeconds(5)).scan(scanRequest(dataFile), scanning);

        assertThat(seen.get()).isSameAs(scanning);
    }

    @Test
    void missingScanningConfigRunsEveryEngine(@TempDir Path tmp) throws Exception {
        Path dataFile = createTestMessage(tmp, "Plain text.");

        ScanEngine clamav = stubEngine("clamav", new ScanResult.Clean("clamav"));
        ScanEngine tika = stubEngine("tika", new ScanResult.Clean("tika"));
        ScanOrchestrator orchestrator = new ScanOrchestrator(
                List.of(clamav, tika), Duration.ofSeconds(5));

        assertThat(orchestrator.scan(scanRequest(dataFile), null)).hasSize(2);
        // a policy that omits an engine's section leaves that engine enabled
        CustomerPolicy.ScanningConfig noSections = new CustomerPolicy.ScanningConfig(null, null, null, null);
        assertThat(orchestrator.scan(scanRequest(dataFile), noSections)).hasSize(2);
    }

    @Test
    void policyEngineTimeoutShortensTheGlobalTimeout(@TempDir Path tmp) throws Exception {
        Path dataFile = createTestMessage(tmp, "Plain text.");
        ScanEngine slowClamav = sleepingEngine("clamav", 2_000);
        // The global 5s would let it finish; the policy's 100ms times it out.
        CustomerPolicy.ScanningConfig scanning = new CustomerPolicy.ScanningConfig(
                new CustomerPolicy.EngineConfig(true, Duration.ofMillis(100)), null, null, null);

        long start = System.nanoTime();
        List<ScanResult> results = new ScanOrchestrator(List.of(slowClamav), Duration.ofSeconds(5))
                .scan(scanRequest(dataFile), scanning);

        assertThat(results.getFirst()).isInstanceOf(ScanResult.EngineFailed.class);
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofMillis(1_500));
    }

    @Test
    void timeoutForUsesPolicyValueCappedByGlobal() {
        Duration global = Duration.ofSeconds(30);
        CustomerPolicy.ScanningConfig scanning = new CustomerPolicy.ScanningConfig(
                new CustomerPolicy.EngineConfig(true, Duration.ofSeconds(10)),
                new CustomerPolicy.PresidioConfig(true, List.of(), 0.5, Duration.ofMinutes(5)),
                new CustomerPolicy.EngineConfig(true, null),
                new CustomerPolicy.TikaConfig(true, 0, List.of()));

        assertThat(ScanOrchestrator.timeoutFor("clamav", scanning, global)).isEqualTo(Duration.ofSeconds(10));
        assertThat(ScanOrchestrator.timeoutFor("presidio", scanning, global)).isEqualTo(global); // capped
        assertThat(ScanOrchestrator.timeoutFor("opennlp", scanning, global)).isEqualTo(global);  // unset
        assertThat(ScanOrchestrator.timeoutFor("tika", scanning, global)).isEqualTo(global);     // no field
        assertThat(ScanOrchestrator.timeoutFor("custom", scanning, global)).isEqualTo(global);
        assertThat(ScanOrchestrator.timeoutFor("clamav", null, global)).isEqualTo(global);
        assertThat(ScanOrchestrator.timeoutFor("clamav", new CustomerPolicy.ScanningConfig(
                new CustomerPolicy.EngineConfig(true, Duration.ZERO), null, null, null), global))
                .isEqualTo(global);
    }

    // ---- helpers ----

    // ----- AI engine (Phase 10g) -----

    private static CustomerPolicy.ScanningConfig withAi(boolean enabled, Duration timeout,
                                                        CustomerPolicy.AiConfig.FailMode mode) {
        var ai = new CustomerPolicy.AiConfig(enabled, timeout, mode,
                new CustomerPolicy.AiChecks(List.of(com.smtpproxy.common.ai.AiCategory.BEC_PAYMENT_FRAUD), null),
                null, null);
        return new CustomerPolicy.ScanningConfig(null, null, null, null, ai);
    }

    @Test
    void aiRunsOnlyWhenEnabledAndTheDirectionHasChecks(@TempDir Path tmp) throws Exception {
        Path dataFile = createTestMessage(tmp, "hello");
        ScanOrchestrator orchestrator = new ScanOrchestrator(List.of(
                stubEngine("clamav", new ScanResult.Clean("clamav")),
                stubEngine("ai", new ScanResult.Clean("ai"))), Duration.ofSeconds(5));

        assertThat(orchestrator.scan(scanRequest(dataFile))).extracting(ScanResult::engineName)
                .containsExactly("clamav");                                    // no policy: no AI
        assertThat(orchestrator.scan(scanRequest(dataFile), scanning(true, true, true)))
                .extracting(ScanResult::engineName).containsExactly("clamav");  // no ai section
        assertThat(orchestrator.scan(scanRequest(dataFile), withAi(false, null, null)))
                .extracting(ScanResult::engineName).containsExactly("clamav");
        assertThat(orchestrator.scan(scanRequest(dataFile), withAi(true, null, null)))
                .extracting(ScanResult::engineName).containsExactly("clamav", "ai");

        EmailEnvelope outbound = new EmailEnvelope("c", com.smtpproxy.common.model.MailDirection.OUTBOUND,
                "s@test.com", List.of("r@test.com"), "<m>", 1, Instant.now());
        assertThat(orchestrator.scan(new ScanRequest(outbound, dataFile), withAi(true, null, null)))
                .extracting(ScanResult::engineName).containsExactly("clamav");  // no outbound checks
    }

    @Test
    void aiTimeoutUsesTheEnginesFailureResult(@TempDir Path tmp) throws Exception {
        Path dataFile = createTestMessage(tmp, "hello");
        ScanEngine slowAi = new ScanEngine() {
            @Override public String engineName() { return "ai"; }
            @Override public CompletableFuture<ScanResult> scan(ScanRequest request) {
                return new CompletableFuture<>();   // never completes
            }
            @Override public ScanResult failureResult(ScanRequest request, String reason) {
                return new ScanResult.Unscanned("ai", reason);
            }
        };
        List<ScanResult> results = new ScanOrchestrator(List.of(slowAi), Duration.ofSeconds(5))
                .scan(scanRequest(dataFile), withAi(true, Duration.ofMillis(200), null));
        assertThat(results).singleElement().isInstanceOf(ScanResult.Unscanned.class);
    }

    @Test
    void aiTimeoutDefaultsToEightSecondsCappedByTheGlobal() {
        assertThat(ScanOrchestrator.timeoutFor("ai", withAi(true, null, null), Duration.ofSeconds(30)))
                .isEqualTo(Duration.ofSeconds(8));
        assertThat(ScanOrchestrator.timeoutFor("ai", withAi(true, null, null), Duration.ofSeconds(5)))
                .isEqualTo(Duration.ofSeconds(5));
        assertThat(ScanOrchestrator.timeoutFor("ai", withAi(true, Duration.ofSeconds(3), null), Duration.ofSeconds(30)))
                .isEqualTo(Duration.ofSeconds(3));
    }

    private static ScanEngine sleepingEngine(String name, long millis) {
        return new ScanEngine() {
            @Override public String engineName() { return name; }
            @Override public CompletableFuture<ScanResult> scan(ScanRequest request) {
                return CompletableFuture.supplyAsync(() -> {
                    try { Thread.sleep(millis); } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    return new ScanResult.Clean(name);
                });
            }
        };
    }

    private static CustomerPolicy.ScanningConfig scanning(boolean clamav, boolean presidio, boolean tika) {
        Duration t = Duration.ofSeconds(5);
        return new CustomerPolicy.ScanningConfig(
                new CustomerPolicy.EngineConfig(clamav, t),
                new CustomerPolicy.PresidioConfig(presidio, List.of(), 0.5, t),
                new CustomerPolicy.EngineConfig(false, t),
                new CustomerPolicy.TikaConfig(tika, 10_485_760L, List.of()));
    }

    private static ScanEngine stubEngine(String name, ScanResult result) {
        return new ScanEngine() {
            @Override public String engineName() { return name; }
            @Override public CompletableFuture<ScanResult> scan(ScanRequest request) {
                return CompletableFuture.completedFuture(result);
            }
        };
    }

    private static Path createTestMessage(Path dir, String body) throws Exception {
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
