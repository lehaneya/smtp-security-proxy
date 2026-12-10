package com.smtpproxy.scan;

import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.ScanRequest;
import com.smtpproxy.common.model.ScanResult;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Integration test using a real ClamAV daemon in a Docker container.
 *
 * <p>Uses the EICAR test file (anti-malware test standard) to verify detection.
 * Requires Docker with API version >= 1.40 (set via DOCKER_API_VERSION in surefire config).
 */
class ClamAvScanEngineIntegrationTest {

    /** EICAR standard anti-malware test string — detected by all AV engines, completely harmless. */
    private static final String EICAR_TEST_STRING =
            "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    @SuppressWarnings("resource")
    private static final GenericContainer<?> CLAMAV = new GenericContainer<>("clamav/clamav:1.4")
            .withExposedPorts(3310)
            .waitingFor(Wait.forLogMessage(".*socket found.*", 1))
            .withStartupTimeout(Duration.ofMinutes(3));

    private static ExecutorService executor;

    @BeforeAll
    static void startClamav() {
        CLAMAV.start();
        executor = Executors.newVirtualThreadPerTaskExecutor();
    }

    @AfterAll
    static void stopClamav() {
        CLAMAV.stop();
    }

    @Test
    void eicarFileDetectedAsMalware() throws Exception {
        Path tmpFile = Files.createTempFile("eicar-", ".txt");
        try {
            Files.writeString(tmpFile, EICAR_TEST_STRING);

            ClamAvScanEngine engine = new ClamAvScanEngine(
                    CLAMAV.getHost(), CLAMAV.getMappedPort(3310), 30_000, executor);

            ScanResult result = engine.scan(scanRequest(tmpFile)).get();

            assertThat(result).isInstanceOf(ScanResult.MalwareFound.class);
            ScanResult.MalwareFound mf = (ScanResult.MalwareFound) result;
            assertThat(mf.signature()).containsIgnoringCase("eicar");
        } finally {
            Files.deleteIfExists(tmpFile);
        }
    }

    @Test
    void cleanFileDetectedAsClean() throws Exception {
        Path tmpFile = Files.createTempFile("clean-", ".txt");
        try {
            Files.writeString(tmpFile, "This is a perfectly clean file with no malware.");

            ClamAvScanEngine engine = new ClamAvScanEngine(
                    CLAMAV.getHost(), CLAMAV.getMappedPort(3310), 30_000, executor);

            ScanResult result = engine.scan(scanRequest(tmpFile)).get();

            assertThat(result).isInstanceOf(ScanResult.Clean.class);
        } finally {
            Files.deleteIfExists(tmpFile);
        }
    }

    private static ScanRequest scanRequest(Path dataFile) {
        EmailEnvelope envelope = new EmailEnvelope(
                "test-customer", com.smtpproxy.common.model.MailDirection.INBOUND,
                "sender@test.com", List.of("rcpt@test.com"),
                "<test@msg>", 100, Instant.now());
        return new ScanRequest(envelope, dataFile);
    }
}
