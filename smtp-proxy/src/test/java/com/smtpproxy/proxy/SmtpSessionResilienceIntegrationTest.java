package com.smtpproxy.proxy;

import com.smtpproxy.common.engine.ScanEngine;
import com.smtpproxy.common.model.ScanRequest;
import com.smtpproxy.common.model.ScanResult;
import com.smtpproxy.scan.ScanOrchestrator;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test plan SMTP-SESSION / RES-*: after a temporary failure (451) the SMTP session must be
 * back at its start, so the client can retry, or send its next message, without RSET.
 * RFC 5321 §4.1.1.4 and §3.3: a failed DATA ends the transaction.
 */
class SmtpSessionResilienceIntegrationTest {

    private static final int SMTP_PORT = 19525;
    private static final int SUB_PORT = 19587;

    private static CapturingSmtpServer upstream;
    private static TestProxy proxy;
    /** When set, the scan engine throws from {@code scan()} itself, not via the future. */
    private static final AtomicBoolean engineThrows = new AtomicBoolean();

    @BeforeAll
    static void start() throws Exception {
        upstream = new CapturingSmtpServer();
        ScanEngine flaky = new ScanEngine() {
            @Override public String engineName() { return "flaky"; }
            @Override public CompletableFuture<ScanResult> scan(ScanRequest request) {
                if (engineThrows.get()) throw new IllegalStateException("engine crashed");
                return CompletableFuture.completedFuture(new ScanResult.Clean("flaky"));
            }
        };
        proxy = TestProxy.passthrough(SMTP_PORT, SUB_PORT, upstream.port(),
                new ScanOrchestrator(List.of(flaky), Duration.ofSeconds(5)));
    }

    @AfterAll
    static void stop() throws Exception {
        proxy.close();
        upstream.close();
    }

    @BeforeEach
    void reset() {
        upstream.reset();
        engineThrows.set(false);
    }

    @Test
    void afterUpstreamTemporaryFailureTheSameSessionCanSendAgain() throws Exception {
        upstream.dataEndReply.set("451 4.3.0 upstream busy");
        try (RawSmtpClient c = RawSmtpClient.open(SMTP_PORT)) {
            assertThat(c.sendMessage("a@internet.test", "b@acme.test", message("first")))
                    .startsWith("451");

            upstream.dataEndReply.set("250 2.0.0 queued");
            // No RSET: a 451 at end of DATA already ended the transaction.
            assertThat(c.sendMessage("a@internet.test", "b@acme.test", message("retry")))
                    .startsWith("250");
        }
        assertThat(upstream.awaitTransactions(1, 5_000)).isTrue();
        assertThat(upstream.transactions.get(0).contentAsLatin1()).contains("Subject: retry");
    }

    @Test
    void afterAPipelineCrashTheSameSessionCanSendAgain() throws Exception {
        engineThrows.set(true);
        try (RawSmtpClient c = RawSmtpClient.open(SMTP_PORT)) {
            assertThat(c.sendMessage("a@internet.test", "b@acme.test", message("first")))
                    .startsWith("451");

            engineThrows.set(false);
            assertThat(c.sendMessage("a@internet.test", "b@acme.test", message("retry")))
                    .startsWith("250");
        }
        assertThat(upstream.awaitTransactions(1, 5_000)).isTrue();
    }

    @Test
    void upstreamUnreachableGives451AndNothingIsLost() throws Exception {
        // Simulated by a 4xx at DATA end; nothing may be recorded as delivered.
        upstream.dataEndReply.set("421 4.4.2 closing");
        try (RawSmtpClient c = RawSmtpClient.open(SMTP_PORT)) {
            assertThat(c.sendMessage("a@internet.test", "b@acme.test", message("lost?")))
                    .startsWith("451");
        }
        assertThat(upstream.transactions).isEmpty();
    }

    private static byte[] message(String subject) {
        return ("Subject: " + subject + "\r\n\r\nbody\r\n.\r\n").getBytes(StandardCharsets.US_ASCII);
    }
}
