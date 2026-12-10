package com.smtpproxy.proxy;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test plan SEC-SMUGGLE: SMTP smuggling (CVE-2023-51764/51765/51766 class).
 *
 * <p>Only {@code CRLF . CRLF} ends DATA (RFC 5321 §4.1.1.4). If the proxy also accepted
 * a bare-LF or bare-CR variant, an attacker sending through a lenient upstream MTA could
 * hide a second transaction (with a spoofed MAIL FROM) inside one message. The proxy would
 * then deliver it as a separate message that skipped the sending MTA's checks.
 *
 * <p>Each variant must reach the upstream as <em>one</em> message that contains the would-be
 * smuggled text as ordinary body content.
 */
class SmtpSmugglingIntegrationTest {

    private static final int SMTP_PORT = 18525;
    private static final int SUB_PORT = 18587;

    private static CapturingSmtpServer upstream;
    private static TestProxy proxy;

    @BeforeAll
    static void start() throws Exception {
        upstream = new CapturingSmtpServer();
        proxy = TestProxy.passthrough(SMTP_PORT, SUB_PORT, upstream.port(), null);
    }

    @AfterAll
    static void stop() throws Exception {
        proxy.close();
        upstream.close();
    }

    @BeforeEach
    void reset() {
        upstream.reset();
    }

    @ParameterizedTest(name = "fake end of data: {0}")
    @ValueSource(strings = {"\\n.\\n", "\\n.\\r\\n", "\\r\\n.\\n", "\\r.\\r\\n", "\\r\\n.\\r"})
    void nonStandardEndOfDataDoesNotSplitTheMessage(String escaped) throws Exception {
        String fakeEnd = escaped.replace("\\r", "\r").replace("\\n", "\n");
        String payload = "From: user@sender.test\r\nSubject: carrier\r\n\r\nhello"
                + fakeEnd
                + "MAIL FROM:<ceo@bank.test>\r\n"
                + "RCPT TO:<victim@acme.test>\r\n"
                + "DATA\r\n"
                + "From: ceo@bank.test\r\nSubject: smuggled\r\n\r\npay now\r\n"
                + ".\r\n";

        try (RawSmtpClient c = RawSmtpClient.open(SMTP_PORT)) {
            String r = c.sendMessage("user@sender.test", "friend@acme.test",
                    payload.getBytes(StandardCharsets.US_ASCII));
            assertThat(r).startsWith("250");
            // The session must be back at the start: one transaction, nothing pending.
            assertThat(c.command("NOOP")).startsWith("250");
        }

        assertThat(upstream.awaitTransactions(1, 5_000)).isTrue();
        Thread.sleep(300);   // give a smuggled second transaction time to show up
        assertThat(upstream.mailCommands.get()).as("MAIL commands seen upstream").isEqualTo(1);
        assertThat(upstream.transactions).hasSize(1);
        CapturingSmtpServer.Transaction only = upstream.transactions.get(0);
        assertThat(only.mailFrom()).isEqualTo("<user@sender.test>");
        assertThat(only.contentAsLatin1()).contains("Subject: carrier").contains("smuggled");
    }
}
