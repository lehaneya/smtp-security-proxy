package com.smtpproxy.proxy;

import com.icegreen.greenmail.junit5.GreenMailExtension;
import com.icegreen.greenmail.util.ServerSetup;
import com.smtpproxy.common.relay.SmtpRelayClient;
import com.smtpproxy.common.relay.SmtpRelayConfig;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Integration tests for SMTP AUTH PLAIN and AUTH LOGIN on the submission port.
 *
 * <p>Topology:
 * <pre>
 *   [Test SMTP client] → [SmtpProxyServer :15525 (no-auth) / :15587 (auth)]  → [GreenMail :15526]
 * </pre>
 *
 * Uses raw socket dialogs so every byte of the AUTH exchange can be verified.
 */
class SmtpAuthIntegrationTest {

    @RegisterExtension
    static GreenMailExtension greenMail = new GreenMailExtension(
            new ServerSetup(15526, "localhost", ServerSetup.PROTOCOL_SMTP));

    private static SmtpProxyServer proxyServer;
    private static Thread proxyThread;

    /** Submission port with AUTH required. */
    private static final int SUB_PORT = 15587;
    /** SMTP port with no AUTH. */
    private static final int SMTP_PORT = 15525;

    private static final String USER = "smtpuser";
    private static final String PASS = "s3cr3t";

    @BeforeAll
    static void startProxy() throws Exception {
        ProxyConfig config = new ProxyConfig(
                "localhost", SMTP_PORT, SUB_PORT, "localhost", 15526, "", 0,
                26_214_400L, Path.of(System.getProperty("java.io.tmpdir")),
                "auth-test",
                false, null, null, false,
                null, "", 60L, Path.of(System.getProperty("java.io.tmpdir")), 0, "", "",
                Map.of(USER, PASS), "", ""
        );
        SmtpRelayClient relayClient = new SmtpRelayClient(
                new SmtpRelayConfig(config.hostname(), config.relayHost(), config.relayPort()));
        proxyServer = new SmtpProxyServer(config, relayClient, null, null, null, null);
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

    // -------------------------------------------------------------------------
    // Submission port (requireAuth=true)
    // -------------------------------------------------------------------------

    @Test
    void ehloAdvertisesAuthOnSubmissionPort() throws Exception {
        try (SmtpDialogue d = new SmtpDialogue(SUB_PORT)) {
            d.readGreeting();
            d.send("EHLO test.local");
            String ehloResponse = d.readMultilineResponse();
            assertThat(ehloResponse).contains("AUTH PLAIN LOGIN");
        }
    }

    @Test
    void mailFromWithoutAuthReturns530() throws Exception {
        try (SmtpDialogue d = new SmtpDialogue(SUB_PORT)) {
            d.readGreeting();
            d.send("EHLO test.local");
            d.readMultilineResponse();

            d.send("MAIL FROM:<sender@example.com>");
            String resp = d.readLine();
            assertThat(resp).startsWith("530");
        }
    }

    @Test
    void authPlainInlineSuccess() throws Exception {
        try (SmtpDialogue d = new SmtpDialogue(SUB_PORT)) {
            d.readGreeting();
            d.send("EHLO test.local");
            d.readMultilineResponse();

            // AUTH PLAIN with credentials inline: base64("\0user\0pass")
            d.send("AUTH PLAIN " + plainCredentials(USER, PASS));
            assertThat(d.readLine()).startsWith("235");
        }
    }

    @Test
    void authPlainTwoStepSuccess() throws Exception {
        try (SmtpDialogue d = new SmtpDialogue(SUB_PORT)) {
            d.readGreeting();
            d.send("EHLO test.local");
            d.readMultilineResponse();

            // Two-step: AUTH PLAIN → 334 → credentials
            d.send("AUTH PLAIN");
            assertThat(d.readLine()).startsWith("334");

            d.send(plainCredentials(USER, PASS));
            assertThat(d.readLine()).startsWith("235");
        }
    }

    @Test
    void authLoginSuccess() throws Exception {
        try (SmtpDialogue d = new SmtpDialogue(SUB_PORT)) {
            d.readGreeting();
            d.send("EHLO test.local");
            d.readMultilineResponse();

            // AUTH LOGIN → 334 Username: → base64(user) → 334 Password: → base64(pass) → 235
            d.send("AUTH LOGIN");
            String challenge1 = d.readLine();
            assertThat(challenge1).startsWith("334");
            assertThat(new String(Base64.getDecoder().decode(challenge1.substring(4).trim()),
                    StandardCharsets.UTF_8)).isEqualTo("Username:");

            d.send(Base64.getEncoder().encodeToString(USER.getBytes(StandardCharsets.UTF_8)));
            String challenge2 = d.readLine();
            assertThat(challenge2).startsWith("334");
            assertThat(new String(Base64.getDecoder().decode(challenge2.substring(4).trim()),
                    StandardCharsets.UTF_8)).isEqualTo("Password:");

            d.send(Base64.getEncoder().encodeToString(PASS.getBytes(StandardCharsets.UTF_8)));
            assertThat(d.readLine()).startsWith("235");
        }
    }

    @Test
    void authPlainWrongPasswordReturns535() throws Exception {
        try (SmtpDialogue d = new SmtpDialogue(SUB_PORT)) {
            d.readGreeting();
            d.send("EHLO test.local");
            d.readMultilineResponse();

            d.send("AUTH PLAIN " + plainCredentials(USER, "wrongpass"));
            assertThat(d.readLine()).startsWith("535");
        }
    }

    @Test
    void authPlainUnknownUserReturns535() throws Exception {
        try (SmtpDialogue d = new SmtpDialogue(SUB_PORT)) {
            d.readGreeting();
            d.send("EHLO test.local");
            d.readMultilineResponse();

            d.send("AUTH PLAIN " + plainCredentials("nobody", PASS));
            assertThat(d.readLine()).startsWith("535");
        }
    }

    @Test
    void doubleAuthReturns503() throws Exception {
        try (SmtpDialogue d = new SmtpDialogue(SUB_PORT)) {
            d.readGreeting();
            d.send("EHLO test.local");
            d.readMultilineResponse();

            d.send("AUTH PLAIN " + plainCredentials(USER, PASS));
            assertThat(d.readLine()).startsWith("235");

            d.send("AUTH PLAIN " + plainCredentials(USER, PASS));
            assertThat(d.readLine()).startsWith("503");
        }
    }

    @Test
    void fullDeliveryAfterAuthPlain() throws Exception {
        greenMail.setUser("recipient@example.com", "pw");

        try (SmtpDialogue d = new SmtpDialogue(SUB_PORT)) {
            d.readGreeting();
            d.send("EHLO test.local");
            d.readMultilineResponse();

            d.send("AUTH PLAIN " + plainCredentials(USER, PASS));
            assertThat(d.readLine()).startsWith("235");

            d.send("MAIL FROM:<sender@example.com>");
            assertThat(d.readLine()).startsWith("250");

            d.send("RCPT TO:<recipient@example.com>");
            assertThat(d.readLine()).startsWith("250");

            d.send("DATA");
            assertThat(d.readLine()).startsWith("354");

            d.send("From: sender@example.com");
            d.send("To: recipient@example.com");
            d.send("Subject: Auth delivery test");
            d.send("");
            d.send("Hello from authenticated sender.");
            d.send(".");
            assertThat(d.readLine()).startsWith("250");
        }

        // Allow relay to complete
        Thread.sleep(800);
        assertThat(greenMail.getReceivedMessages()).hasSize(1);
        assertThat(greenMail.getReceivedMessages()[0].getSubject()).isEqualTo("Auth delivery test");
    }

    // -------------------------------------------------------------------------
    // SMTP port (requireAuth=false) — no AUTH advertised or required
    // -------------------------------------------------------------------------

    @Test
    void smtpPortDoesNotAdvertiseAuth() throws Exception {
        try (SmtpDialogue d = new SmtpDialogue(SMTP_PORT)) {
            d.readGreeting();
            d.send("EHLO test.local");
            String response = d.readMultilineResponse();
            assertThat(response).doesNotContain("AUTH");
        }
    }

    @Test
    void smtpPortAllowsMailFromWithoutAuth() throws Exception {
        try (SmtpDialogue d = new SmtpDialogue(SMTP_PORT)) {
            d.readGreeting();
            d.send("EHLO test.local");
            d.readMultilineResponse();

            d.send("MAIL FROM:<server@example.com>");
            assertThat(d.readLine()).startsWith("250");
        }
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /** Encodes AUTH PLAIN credentials: base64("\0user\0password"). */
    private static String plainCredentials(String user, String password) {
        byte[] userBytes = user.getBytes(StandardCharsets.UTF_8);
        byte[] passBytes = password.getBytes(StandardCharsets.UTF_8);
        byte[] combined = new byte[1 + userBytes.length + 1 + passBytes.length];
        combined[0] = 0;
        System.arraycopy(userBytes, 0, combined, 1, userBytes.length);
        combined[1 + userBytes.length] = 0;
        System.arraycopy(passBytes, 0, combined, 2 + userBytes.length, passBytes.length);
        return Base64.getEncoder().encodeToString(combined);
    }

    /**
     * Minimal raw-socket SMTP dialogue helper. Reads and writes plain text lines.
     */
    static class SmtpDialogue implements AutoCloseable {
        private final Socket socket;
        private final BufferedReader reader;
        private final PrintWriter writer;

        SmtpDialogue(int port) throws IOException {
            socket = new Socket("localhost", port);
            reader = new BufferedReader(
                    new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
            writer = new PrintWriter(socket.getOutputStream(), false, StandardCharsets.UTF_8);
        }

        /** Reads and discards the server greeting line(s). */
        void readGreeting() throws IOException {
            readMultilineResponse();
        }

        /**
         * Reads a (possibly multi-line) SMTP response. Continuation lines have the form
         * {@code NNN-text}; the final line is {@code NNN text}. Returns the full block
         * as a single string with newlines.
         */
        String readMultilineResponse() throws IOException {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                sb.append(line).append('\n');
                // Final line: code followed by a space (not a dash)
                if (line.length() >= 4 && line.charAt(3) == ' ') break;
                if (line.length() < 4) break;
            }
            return sb.toString();
        }

        String readLine() throws IOException {
            return reader.readLine();
        }

        void send(String line) throws IOException {
            writer.print(line + "\r\n");
            writer.flush();
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }
}
