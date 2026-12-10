package com.smtpproxy.proxy;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test plan SMTP-DATA-*: the proxy must relay the message body byte for byte. It advertises
 * 8BITMIME, so 8-bit bytes that are not UTF-8 (Latin-1, binary-ish text) must survive, and
 * dot-stuffing must round-trip.
 *
 * <pre>
 *   [RawSmtpClient] → [proxy :17525, passthrough] → [CapturingSmtpServer]
 * </pre>
 */
class SmtpDataFidelityIntegrationTest {

    private static final int SMTP_PORT = 17525;
    private static final int SUB_PORT = 17587;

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

    @Test
    void eightBitBytesThatAreNotUtf8ArriveUnchanged() throws Exception {
        byte[] message = bytes(
                "From: a@internet.test\r\n",
                "Subject: latin-1\r\n",
                "Content-Type: text/plain; charset=iso-8859-1\r\n",
                "Content-Transfer-Encoding: 8bit\r\n",
                "\r\n");
        // "café", then lone high bytes that are invalid as UTF-8
        byte[] body = {'c', 'a', 'f', (byte) 0xE9, ' ', (byte) 0xFF, (byte) 0x80, (byte) 0xA0,
                ' ', 'e', 'n', 'd', '\r', '\n'};
        byte[] expected = concat(message, body);

        try (RawSmtpClient c = RawSmtpClient.open(SMTP_PORT)) {
            String r = c.sendMessage("a@internet.test", "b@acme.test",
                    concat(expected, ".\r\n".getBytes(StandardCharsets.US_ASCII)));
            assertThat(r).startsWith("250");
        }

        assertThat(upstream.awaitTransactions(1, 5_000)).isTrue();
        assertThat(withoutOurTrace(upstream.transactions.get(0).content())).isEqualTo(expected);
    }

    @Test
    void dotStuffedLinesRoundTrip() throws Exception {
        String meant = "Subject: dots\r\n\r\n.\r\n..\r\n.hidden\r\n...three\r\nlast\r\n";
        // What a compliant client sends: every line starting with "." gets one more.
        String stuffed = "Subject: dots\r\n\r\n..\r\n...\r\n..hidden\r\n....three\r\nlast\r\n.\r\n";

        try (RawSmtpClient c = RawSmtpClient.open(SMTP_PORT)) {
            assertThat(c.sendMessage("a@internet.test", "b@acme.test",
                    stuffed.getBytes(StandardCharsets.US_ASCII))).startsWith("250");
        }

        assertThat(upstream.awaitTransactions(1, 5_000)).isTrue();
        assertThat(withoutOurTrace(upstream.transactions.get(0).contentAsLatin1())).isEqualTo(meant);
    }

    @Test
    void longLinesUpToTheDecoderLimitArriveUnchanged() throws Exception {
        String rfcMax = "x".repeat(998);           // RFC 5321 limit without CRLF
        String generous = "y".repeat(4000);        // under the proxy's 4096-byte frame limit
        String meant = "Subject: long\r\n\r\n" + rfcMax + "\r\n" + generous + "\r\n";

        try (RawSmtpClient c = RawSmtpClient.open(SMTP_PORT)) {
            assertThat(c.sendMessage("a@internet.test", "b@acme.test",
                    (meant + ".\r\n").getBytes(StandardCharsets.US_ASCII))).startsWith("250");
        }

        assertThat(upstream.awaitTransactions(1, 5_000)).isTrue();
        assertThat(withoutOurTrace(upstream.transactions.get(0).contentAsLatin1())).isEqualTo(meant);
    }

    @Test
    void bareLineFeedsInTheBodyAreNormalisedToCrlf() throws Exception {
        String sent = "Subject: lf\r\n\r\none\ntwo\r\n.\r\n";

        try (RawSmtpClient c = RawSmtpClient.open(SMTP_PORT)) {
            assertThat(c.sendMessage("a@internet.test", "b@acme.test",
                    sent.getBytes(StandardCharsets.US_ASCII))).startsWith("250");
        }

        assertThat(upstream.awaitTransactions(1, 5_000)).isTrue();
        assertThat(withoutOurTrace(upstream.transactions.get(0).contentAsLatin1()))
                .isEqualTo("Subject: lf\r\n\r\none\r\ntwo\r\n");
    }

    @Test
    void severalMessagesInOneSessionEachArriveWhole() throws Exception {
        try (RawSmtpClient c = RawSmtpClient.open(SMTP_PORT)) {
            for (int i = 1; i <= 3; i++) {
                String msg = "Subject: n" + i + "\r\n\r\nbody " + i + "\r\n.\r\n";
                assertThat(c.sendMessage("a@internet.test", "b@acme.test",
                        msg.getBytes(StandardCharsets.US_ASCII))).startsWith("250");
            }
        }

        assertThat(upstream.awaitTransactions(3, 5_000)).isTrue();
        assertThat(upstream.transactions).extracting(t -> withoutOurTrace(t.contentAsLatin1()))
                .containsExactly(
                        "Subject: n1\r\n\r\nbody 1\r\n",
                        "Subject: n2\r\n\r\nbody 2\r\n",
                        "Subject: n3\r\n\r\nbody 3\r\n");
    }

    /**
     * The proxy prepends its own {@code Received:} header (a first line plus folded lines that
     * start with a tab); checks it is there and returns the message the client sent.
     */
    private static String withoutOurTrace(String relayed) {
        assertThat(relayed).startsWith("Received: from ");
        int end = relayed.indexOf("\r\n");
        while (end >= 0 && relayed.startsWith("\t", end + 2)) end = relayed.indexOf("\r\n", end + 2);
        assertThat(relayed.substring(0, end)).contains("(smtp-proxy) with ESMTP");
        return relayed.substring(end + 2);
    }

    private static byte[] withoutOurTrace(byte[] relayed) {
        return withoutOurTrace(new String(relayed, StandardCharsets.ISO_8859_1))
                .getBytes(StandardCharsets.ISO_8859_1);
    }

    private static byte[] bytes(String... parts) {
        return String.join("", parts).getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] concat(byte[] a, byte[] b) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(a);
        out.writeBytes(b);
        return out.toByteArray();
    }
}
