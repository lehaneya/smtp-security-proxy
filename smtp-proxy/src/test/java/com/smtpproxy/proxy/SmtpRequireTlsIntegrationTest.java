package com.smtpproxy.proxy;

import com.icegreen.greenmail.junit5.GreenMailExtension;
import com.icegreen.greenmail.util.ServerSetup;
import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.relay.SmtpRelayClient;
import com.smtpproxy.common.relay.SmtpRelayConfig;
import com.smtpproxy.policy.PolicyHolder;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** The policy's {@code tls.requireInbound}: plain-text inbound mail is refused before MAIL FROM. */
class SmtpRequireTlsIntegrationTest {

    private static final int SMTP_PORT = 20525;
    private static final int SUB_PORT = 20587;
    private static final int UPSTREAM_PORT = 20526;

    @RegisterExtension
    static GreenMailExtension greenMail = new GreenMailExtension(
            new ServerSetup(UPSTREAM_PORT, "localhost", ServerSetup.PROTOCOL_SMTP));

    private static SmtpProxyServer proxyServer;
    private static Thread proxyThread;
    private static PolicyHolder policyHolder;

    @BeforeAll
    static void startProxy() throws Exception {
        Path tmp = Files.createTempDirectory("smtp-require-tls-it");
        ProxyConfig config = new ProxyConfig(
                "localhost", SMTP_PORT, SUB_PORT, "localhost", UPSTREAM_PORT, "", 0,
                26_214_400L, tmp, "require-tls-it",
                true, null, null, true,          // STARTTLS on :25 with a self-signed cert
                null, "", 60L, tmp.resolve("quarantine"), 0, "", "",
                Map.of(), "", "");
        SmtpRelayClient relay = new SmtpRelayClient(
                new SmtpRelayConfig(config.hostname(), config.relayHost(), config.relayPort()));
        policyHolder = new PolicyHolder(policy(true));
        proxyServer = new SmtpProxyServer(config, relay, null, policyHolder, null, null);
        proxyThread = Thread.ofVirtual().start(() -> {
            try { proxyServer.start(); } catch (InterruptedException ignored) {}
        });
        long deadline = System.currentTimeMillis() + 10_000;
        while (System.currentTimeMillis() < deadline) {
            try (Socket ignored = new Socket("localhost", SMTP_PORT)) { return; }
            catch (Exception e) { Thread.sleep(50); }
        }
        throw new IllegalStateException("proxy did not start");
    }

    @AfterAll
    static void stopProxy() {
        proxyServer.shutdown();
        proxyThread.interrupt();
    }

    @Test
    void plainTextMailFromIsRefusedWhenPolicyRequiresTls() throws Exception {
        policyHolder.update(policy(true));
        try (Dialogue d = new Dialogue(new Socket("localhost", SMTP_PORT))) {
            d.reply();
            d.command("EHLO client.test");
            assertThat(d.command("MAIL FROM:<a@internet.test>")).startsWith("530 5.7.0");
        }
    }

    @Test
    void mailFromAfterStartTlsIsAccepted() throws Exception {
        policyHolder.update(policy(true));
        try (Socket plain = new Socket("localhost", SMTP_PORT)) {
            Dialogue d = new Dialogue(plain);
            d.reply();
            d.command("EHLO client.test");
            assertThat(d.command("STARTTLS")).startsWith("220");
            SSLSocket tls = (SSLSocket) trustAll().getSocketFactory()
                    .createSocket(plain, "localhost", SMTP_PORT, true);
            tls.startHandshake();
            Dialogue t = new Dialogue(tls);
            t.command("EHLO client.test");
            assertThat(t.command("MAIL FROM:<a@internet.test>")).startsWith("250");
        }
    }

    @Test
    void hybridPostQuantumAndClassicalOnlyClientsBothNegotiate() throws Exception {
        policyHolder.update(policy(true));
        for (String group : new String[]{"X25519MLKEM768", "x25519"}) {
            try (Socket plain = new Socket("localhost", SMTP_PORT)) {
                Dialogue d = new Dialogue(plain);
                d.reply();
                d.command("EHLO client.test");
                assertThat(d.command("STARTTLS")).startsWith("220");
                SSLSocket tls = (SSLSocket) trustAll().getSocketFactory()
                        .createSocket(plain, "localhost", SMTP_PORT, true);
                var params = tls.getSSLParameters();
                params.setNamedGroups(new String[]{group});     // a client offering only this group
                params.setProtocols(new String[]{"TLSv1.3"});
                tls.setSSLParameters(params);
                tls.startHandshake();
                assertThat(tls.getSession().getProtocol()).isEqualTo("TLSv1.3");
                Dialogue t = new Dialogue(tls);
                t.command("EHLO client.test");
                assertThat(t.command("MAIL FROM:<a@internet.test>")).as(group).startsWith("250");
            }
        }
    }

    @Test
    void plainTextIsAcceptedWithoutTheFlag() throws Exception {
        policyHolder.update(policy(false));
        try (Dialogue d = new Dialogue(new Socket("localhost", SMTP_PORT))) {
            d.reply();
            d.command("EHLO client.test");
            assertThat(d.command("MAIL FROM:<a@internet.test>")).startsWith("250");
        }
    }

    // -------------------------------------------------------------------------

    private static CustomerPolicy policy(boolean requireInbound) {
        return new CustomerPolicy("require-tls-it", 1, Instant.now(), null, List.of(),
                null, null, null, null, null, null, new CustomerPolicy.TlsConfig(requireInbound));
    }

    private static SSLContext trustAll() throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, new TrustManager[]{new X509TrustManager() {
            @Override public void checkClientTrusted(X509Certificate[] c, String a) {}
            @Override public void checkServerTrusted(X509Certificate[] c, String a) {}
            @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        }}, null);
        return ctx;
    }

    /** Line-based SMTP dialogue over a plain or TLS socket. */
    private static final class Dialogue implements AutoCloseable {
        private final Socket socket;
        private final BufferedReader in;
        private final BufferedWriter out;

        Dialogue(Socket socket) throws Exception {
            this.socket = socket;
            socket.setSoTimeout(10_000);
            in = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
            out = new BufferedWriter(new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.US_ASCII));
        }

        String command(String line) throws Exception {
            out.write(line + "\r\n");
            out.flush();
            return reply();
        }

        String reply() throws Exception {
            String line;
            do {
                line = in.readLine();
                if (line == null) return null;
            } while (line.length() >= 4 && line.charAt(3) == '-');
            return line;
        }

        @Override public void close() throws Exception { socket.close(); }
    }
}
