package com.smtpproxy.proxy;

import com.smtpproxy.common.relay.SmtpRelayClient;
import com.smtpproxy.common.relay.SmtpRelayConfig;
import com.smtpproxy.proxy.SmtpAuthIntegrationTest.SmtpDialogue;
import com.smtpproxy.proxy.metrics.ProxyMetrics;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * AUTH failure throttling on the submission port (#26): a connection is closed after too many
 * failures, and an address that failed too often is locked out, even with the right password.
 * Each test gets a fresh proxy, because the lockout state belongs to the server.
 */
class SmtpAuthThrottleIntegrationTest {

    private static final int SMTP_PORT = 15625;
    private static final int SUB_PORT = 15627;
    private static final String USER = "smtpuser";
    private static final String PASS = "s3cr3t";

    private SmtpProxyServer proxyServer;
    private Thread proxyThread;
    private ProxyMetrics metrics;

    @BeforeEach
    void startProxy() throws Exception {
        ProxyConfig config = new ProxyConfig(
                "localhost", SMTP_PORT, SUB_PORT, "localhost", 15626, "", 0,
                26_214_400L, Path.of(System.getProperty("java.io.tmpdir")),
                "auth-throttle-test",
                false, null, null, false,
                null, "", 60L, Path.of(System.getProperty("java.io.tmpdir")), 0, "", "",
                Map.of(USER, PASS), "", "");
        SmtpRelayClient relay = new SmtpRelayClient(
                new SmtpRelayConfig(config.hostname(), config.relayHost(), config.relayPort()));
        // 4 failures per address, 2 per connection.
        AuthThrottle throttle = new AuthThrottle(new AuthThrottle.Settings(4, Duration.ofMinutes(15), 2, 4));
        metrics = new ProxyMetrics("auth-throttle-test");
        proxyServer = new SmtpProxyServer(config, relay, null, null, null, null, null, metrics,
                new SmtpAuthenticator(config.authCredentials(), false, throttle));
        proxyThread = Thread.ofVirtual().start(() -> {
            try { proxyServer.start(); } catch (InterruptedException ignored) {}
        });
        awaitListening(SUB_PORT);
    }

    /**
     * Each test gets a fresh proxy (fresh throttle) on the same ports. Netty's graceful shutdown
     * returns before the listening sockets close, so wait for them to be free, or the next test's
     * bind fails and its client gets "Connection refused" (seen on CI).
     */
    @AfterEach
    void stopProxy() throws Exception {
        proxyServer.shutdown();
        proxyThread.interrupt();
        awaitFree(SMTP_PORT);
        awaitFree(SUB_PORT);
    }

    private static void awaitListening(int port) throws InterruptedException {
        long deadline = System.currentTimeMillis() + 10_000;
        while (System.currentTimeMillis() < deadline) {
            try (java.net.Socket ignored = new java.net.Socket("localhost", port)) {
                return;
            } catch (java.io.IOException e) {
                Thread.sleep(50);
            }
        }
        throw new IllegalStateException("proxy did not start listening on " + port);
    }

    private static void awaitFree(int port) throws InterruptedException {
        long deadline = System.currentTimeMillis() + 15_000;
        while (System.currentTimeMillis() < deadline) {
            try (java.net.ServerSocket s = new java.net.ServerSocket()) {
                s.setReuseAddress(true);
                s.bind(new java.net.InetSocketAddress(port));
                return;
            } catch (java.io.IOException e) {
                Thread.sleep(50);
            }
        }
        throw new IllegalStateException("port " + port + " still in use after shutdown");
    }

    @Test
    void connectionIsClosedAfterTooManyFailures() throws Exception {
        try (SmtpDialogue d = open()) {
            d.send("AUTH PLAIN " + plain(USER, "wrong1"));
            assertThat(d.readLine()).startsWith("535");
            d.send("AUTH PLAIN " + plain(USER, "wrong2"));
            assertThat(d.readLine()).startsWith("421 4.7.0");
            assertThat(d.readLine()).isNull();   // server closed the connection
        }
        // Two failures so far: below the per-address limit, so a new connection may log in.
        try (SmtpDialogue d = open()) {
            d.send("AUTH PLAIN " + plain(USER, PASS));
            assertThat(d.readLine()).startsWith("235");
        }
    }

    @Test
    void addressIsLockedOutEvenWithTheRightPassword() throws Exception {
        for (int i = 0; i < 2; i++) {
            try (SmtpDialogue d = open()) {
                d.send("AUTH PLAIN " + plain(USER, "wrong-a" + i));
                assertThat(d.readLine()).startsWith("535");
                d.send("AUTH PLAIN " + plain(USER, "wrong-b" + i));
                assertThat(d.readLine()).startsWith("421");
            }
        }
        try (SmtpDialogue d = open()) {
            d.send("AUTH PLAIN " + plain(USER, PASS));
            assertThat(d.readLine()).startsWith("421 4.7.0 Too many failed");
            assertThat(d.readLine()).isNull();
        }
        // AUTH LOGIN is refused the same way once the credentials are in.
        try (SmtpDialogue d = open()) {
            d.send("AUTH LOGIN");
            assertThat(d.readLine()).startsWith("334");
            d.send(b64(USER));
            assertThat(d.readLine()).startsWith("334");
            d.send(b64(PASS));
            assertThat(d.readLine()).startsWith("421");
        }
        assertThat(metrics.registry().get("smtp_auth_attempts_total").tag("result", "locked").counter().count())
                .isEqualTo(2.0);
        assertThat(metrics.registry().get("smtp_auth_attempts_total").tag("result", "invalid").counter().count())
                .isEqualTo(4.0);
    }

    private static SmtpDialogue open() throws Exception {
        SmtpDialogue d = new SmtpDialogue(SUB_PORT);
        d.readGreeting();
        d.send("EHLO test.local");
        d.readMultilineResponse();
        return d;
    }

    private static String b64(String s) {
        return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static String plain(String user, String password) {
        return b64("\0" + user + "\0" + password);
    }
}
