package com.smtpproxy.proxy;

import com.icegreen.greenmail.junit5.GreenMailExtension;
import com.icegreen.greenmail.util.ServerSetup;
import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.relay.SmtpRelayClient;
import com.smtpproxy.common.relay.SmtpRelayConfig;
import com.smtpproxy.policy.PolicyHolder;
import com.smtpproxy.proxy.SmtpAuthIntegrationTest.SmtpDialogue;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.security.crypto.bcrypt.BCrypt;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Phase 8d tenant settings, end to end through the proxy: accepted domains, the policy's
 * message size limit (and its enforcement during DATA), and API-managed SMTP AUTH users.
 *
 * <pre>
 *   [raw socket client] → [proxy :16525 / :16587 (submission)] → [GreenMail :16526]
 * </pre>
 */
class SmtpTenantSettingsIntegrationTest {

    private static final int SMTP_PORT = 16525;
    private static final int SUB_PORT = 16587;
    private static final int UPSTREAM_PORT = 16526;
    private static final long ENV_MAX_BYTES = 100_000L;

    @RegisterExtension
    static GreenMailExtension greenMail = new GreenMailExtension(
            new ServerSetup(UPSTREAM_PORT, "localhost", ServerSetup.PROTOCOL_SMTP));

    private static SmtpProxyServer proxyServer;
    private static Thread proxyThread;
    private static PolicyHolder policyHolder;
    private static SmtpAuthenticator authenticator;

    @BeforeAll
    static void startProxy() throws Exception {
        Path tmp = Files.createTempDirectory("smtp-tenant-it");
        ProxyConfig config = new ProxyConfig(
                "localhost", SMTP_PORT, SUB_PORT, "localhost", UPSTREAM_PORT, "", 0,
                ENV_MAX_BYTES, tmp, "tenant-it",
                false, null, null, false,
                null, "", 60L, tmp.resolve("quarantine"), 0, "", "",
                Map.of(), "", "");
        SmtpRelayClient relay = new SmtpRelayClient(
                new SmtpRelayConfig(config.hostname(), config.relayHost(), config.relayPort()));
        policyHolder = new PolicyHolder(policy(null, null));
        // API users on, nothing loaded yet: AUTH is required and answers 454 until users load.
        authenticator = new SmtpAuthenticator(Map.of(), true);
        proxyServer = new SmtpProxyServer(config, relay, relay, null, policyHolder, null, null, null,
                authenticator);
        proxyThread = Thread.ofVirtual().start(() -> {
            try { proxyServer.start(); } catch (InterruptedException ignored) {}
        });
        Thread.sleep(400);
    }

    @AfterAll
    static void stopProxy() {
        proxyServer.shutdown();
        proxyThread.interrupt();
    }

    @BeforeEach
    void reset() throws Exception {
        greenMail.purgeEmailFromAllMailboxes();
        policyHolder.update(policy(null, null));
    }

    // ---- accepted domains -------------------------------------------------------------------

    @Test
    void inboundRecipientOutsideAcceptedDomainsIsRefused() throws Exception {
        policyHolder.update(policy(new CustomerPolicy.DomainsConfig(List.of("acme.test", "*.acme.test"), null), null));
        try (SmtpDialogue d = open(SMTP_PORT)) {
            d.send("MAIL FROM:<someone@internet.test>");
            assertThat(d.readLine()).startsWith("250");
            d.send("RCPT TO:<victim@elsewhere.test>");
            assertThat(d.readLine()).startsWith("550 5.7.1");
            d.send("RCPT TO:<alice@ACME.test>");
            assertThat(d.readLine()).startsWith("250");
            d.send("RCPT TO:<bob@eu.acme.test>");
            assertThat(d.readLine()).startsWith("250");
        }
    }

    @Test
    void requireInboundTlsFailsClosedWhenTheListenerHasNoTls() throws Exception {
        // This proxy runs without TLS, so STARTTLS can never be issued: inbound mail is refused
        // rather than accepted in plain text.
        policyHolder.update(new CustomerPolicy("tenant-it", 1, Instant.now(), null, List.of(),
                null, null, null, null, null, null, new CustomerPolicy.TlsConfig(true)));
        try (SmtpDialogue d = open(SMTP_PORT)) {
            d.send("MAIL FROM:<someone@internet.test>");
            assertThat(d.readLine()).startsWith("530 5.7.0");
        }
    }

    @Test
    void noDomainsBlockAcceptsAnyRecipient() throws Exception {
        try (SmtpDialogue d = open(SMTP_PORT)) {
            d.send("MAIL FROM:<someone@internet.test>");
            d.readLine();
            d.send("RCPT TO:<anyone@anywhere.test>");
            assertThat(d.readLine()).startsWith("250");
        }
    }

    @Test
    void submissionSenderOutsideOutboundDomainsIsRefused() throws Exception {
        policyHolder.update(policy(new CustomerPolicy.DomainsConfig(null, List.of("acme.test")), null));
        loadUser();
        try (SmtpDialogue d = open(SUB_PORT)) {
            d.send("AUTH PLAIN " + plain("alice", "submission-pass"));
            assertThat(d.readLine()).startsWith("235");
            d.send("MAIL FROM:<ceo@spoofed.test>");
            assertThat(d.readLine()).startsWith("550 5.7.1");
            d.send("MAIL FROM:<>");
            assertThat(d.readLine()).startsWith("250");          // bounces stay allowed
            d.send("RSET");
            d.readLine();
            d.send("MAIL FROM:<alice@acme.test>");
            assertThat(d.readLine()).startsWith("250");
        }
    }

    // ---- message size ---------------------------------------------------------------------------

    @Test
    void policyLimitIsAdvertisedAndEnforced() throws Exception {
        policyHolder.update(policy(null, new CustomerPolicy.LimitsConfig(2_000)));
        try (SmtpDialogue d = new SmtpDialogue(SMTP_PORT)) {
            d.readGreeting();
            d.send("EHLO client.test");
            assertThat(d.readMultilineResponse()).contains("SIZE 2000");

            d.send("MAIL FROM:<a@internet.test> SIZE=5000");
            assertThat(d.readLine()).startsWith("552 5.3.4");

            // Undeclared size, oversized body: refused at end of DATA, nothing relayed.
            sendMessage(d, "Too big", "x".repeat(100), 40);
            assertThat(d.readLine()).startsWith("552 5.3.4");

            // The session is usable again afterwards.
            sendMessage(d, "Small", "hello", 1);
            assertThat(d.readLine()).startsWith("250");
        }
        assertThat(greenMail.waitForIncomingEmail(3_000, 1)).isTrue();
        assertThat(greenMail.getReceivedMessages()).hasSize(1);
        assertThat(greenMail.getReceivedMessages()[0].getSubject()).isEqualTo("Small");
    }

    @Test
    void esmtpParametersAreNotPartOfTheRelayedSender() throws Exception {
        policyHolder.update(policy(new CustomerPolicy.DomainsConfig(List.of("acme.test"), null), null));
        try (SmtpDialogue d = open(SMTP_PORT)) {
            d.send("MAIL FROM:<sender@internet.test> SIZE=120 BODY=8BITMIME");
            assertThat(d.readLine()).startsWith("250");
            d.send("RCPT TO:<alice@acme.test>");
            assertThat(d.readLine()).startsWith("250");
            d.send("DATA");
            assertThat(d.readLine()).startsWith("354");
            d.send("Subject: With params");
            d.send("");
            d.send("hello");
            d.send(".");
            assertThat(d.readLine()).startsWith("250");
        }
        assertThat(greenMail.waitForIncomingEmail(3_000, 1)).isTrue();
        assertThat(greenMail.getReceivedMessages()[0].getHeader("Return-Path")[0])
                .isEqualTo("<sender@internet.test>");
    }

    @Test
    void declaredSizeParsing() {
        assertThat(SmtpServerSessionHandler.declaredSize("<a@b.c> SIZE=42")).isEqualTo(42);
        assertThat(SmtpServerSessionHandler.declaredSize("<a@b.c> body=8bitmime size=7")).isEqualTo(7);
        assertThat(SmtpServerSessionHandler.declaredSize("a@b.c SIZE=9")).isEqualTo(9);
        assertThat(SmtpServerSessionHandler.declaredSize("<a@b.c>")).isEqualTo(-1);
        assertThat(SmtpServerSessionHandler.declaredSize("<a@b.c> SIZE=abc")).isEqualTo(-1);
    }

    @Test
    void policyLimitCannotExceedTheEnvCeiling() throws Exception {
        policyHolder.update(policy(null, new CustomerPolicy.LimitsConfig(50_000_000)));
        try (SmtpDialogue d = new SmtpDialogue(SMTP_PORT)) {
            d.readGreeting();
            d.send("EHLO client.test");
            assertThat(d.readMultilineResponse()).contains("SIZE " + ENV_MAX_BYTES);
            d.send("MAIL FROM:<a@internet.test> SIZE=" + (ENV_MAX_BYTES + 1));
            assertThat(d.readLine()).startsWith("552");
        }
    }

    // ---- API-managed SMTP AUTH --------------------------------------------------------------------

    @Test
    void apiUsersRequireAuthAndVerifyBcryptHashes() throws Exception {
        authenticator.updateApiUsers(Map.of());   // reset to an empty (loaded) list
        try (SmtpDialogue d = new SmtpDialogue(SUB_PORT)) {
            d.readGreeting();
            d.send("EHLO client.test");
            assertThat(d.readMultilineResponse()).contains("AUTH PLAIN LOGIN");
            d.send("MAIL FROM:<alice@acme.test>");
            assertThat(d.readLine()).startsWith("530");
            d.send("AUTH PLAIN " + plain("alice", "submission-pass"));
            assertThat(d.readLine()).startsWith("535");   // no users: nobody gets in
        }

        loadUser();
        try (SmtpDialogue d = open(SUB_PORT)) {
            d.send("AUTH PLAIN " + plain("alice", "wrong-password"));
            assertThat(d.readLine()).startsWith("535");
            d.send("AUTH LOGIN");
            assertThat(d.readLine()).startsWith("334");
            d.send(b64("alice"));
            assertThat(d.readLine()).startsWith("334");
            d.send(b64("submission-pass"));
            assertThat(d.readLine()).startsWith("235");
        }
    }

    @Test
    void authBeforeUsersLoadIsATemporaryFailure() throws Exception {
        // A second proxy whose API users have never loaded (management API down at startup).
        Path tmp = Files.createTempDirectory("smtp-tenant-it-2");
        ProxyConfig config = new ProxyConfig(
                "localhost", SMTP_PORT + 10, SUB_PORT + 10, "localhost", UPSTREAM_PORT, "", 0,
                ENV_MAX_BYTES, tmp, "tenant-it",
                false, null, null, false,
                null, "", 60L, tmp.resolve("quarantine"), 0, "", "",
                Map.of(), "", "");
        SmtpRelayClient relay = new SmtpRelayClient(
                new SmtpRelayConfig(config.hostname(), config.relayHost(), config.relayPort()));
        SmtpProxyServer second = new SmtpProxyServer(config, relay, relay, null,
                new PolicyHolder(policy(null, null)), null, null, null,
                new SmtpAuthenticator(Map.of(), true));
        Thread t = Thread.ofVirtual().start(() -> {
            try { second.start(); } catch (InterruptedException ignored) {}
        });
        try {
            Thread.sleep(400);
            try (SmtpDialogue d = open(SUB_PORT + 10)) {
                d.send("AUTH PLAIN " + plain("alice", "submission-pass"));
                assertThat(d.readLine()).startsWith("454 4.7.0");
            }
        } finally {
            second.shutdown();
            t.interrupt();
        }
    }

    // ---- helpers ------------------------------------------------------------------------------------

    private static void loadUser() {
        authenticator.updateApiUsers(Map.of("alice", BCrypt.hashpw("submission-pass", BCrypt.gensalt(4))));
    }

    private static SmtpDialogue open(int port) throws Exception {
        SmtpDialogue d = new SmtpDialogue(port);
        d.readGreeting();
        d.send("EHLO client.test");
        d.readMultilineResponse();
        return d;
    }

    private static void sendMessage(SmtpDialogue d, String subject, String line, int lines) throws Exception {
        d.send("MAIL FROM:<a@internet.test>");
        assertThat(d.readLine()).startsWith("250");
        d.send("RCPT TO:<b@acme.test>");
        assertThat(d.readLine()).startsWith("250");
        d.send("DATA");
        assertThat(d.readLine()).startsWith("354");
        d.send("Subject: " + subject);
        d.send("");
        for (int i = 0; i < lines; i++) d.send(line);
        d.send(".");
    }

    private static String plain(String user, String pass) {
        return b64("\0" + user + "\0" + pass);
    }

    private static String b64(String s) {
        return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static CustomerPolicy policy(CustomerPolicy.DomainsConfig domains, CustomerPolicy.LimitsConfig limits) {
        return new CustomerPolicy("tenant-it", 1, Instant.now(), null, List.of(),
                null, null, null, null, domains, limits);
    }
}
