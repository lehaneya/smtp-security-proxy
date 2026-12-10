package com.smtpproxy.proxy;

import com.icegreen.greenmail.junit5.GreenMailExtension;
import com.icegreen.greenmail.util.ServerSetup;
import com.smtpproxy.common.relay.SmtpRelayClient;
import com.smtpproxy.common.relay.SmtpRelayConfig;
import jakarta.mail.Message;
import jakarta.mail.Session;
import jakarta.mail.Transport;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.Socket;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.util.Properties;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Phase 2 TLS integration tests.
 *
 * <p>Topology:
 * <pre>
 *   [Test client]  →  [SmtpProxyServer :13525 (STARTTLS) / :13587 (implicit TLS)]  →  [GreenMail :13526]
 * </pre>
 */
class SmtpTlsIntegrationTest {

    @RegisterExtension
    static GreenMailExtension greenMail = new GreenMailExtension(
            new ServerSetup(13526, "localhost", ServerSetup.PROTOCOL_SMTP));

    private static SmtpProxyServer proxyServer;
    private static Thread proxyThread;

    @BeforeAll
    static void startProxy() throws Exception {
        ProxyConfig config = new ProxyConfig(
                "localhost",
                13525,   // SMTP port (STARTTLS)
                13587,   // submission port (implicit TLS)
                "localhost",
                13526,   // relay to GreenMail
                "", 0,   // outbound relay (same as inbound)
                26_214_400L,
                Path.of(System.getProperty("java.io.tmpdir")),
                "tls-test",
                true,    // TLS enabled
                null,
                null,
                true,    // self-signed
                null,
                "",
                60L,
                Path.of(System.getProperty("java.io.tmpdir")),
                0,
                "",
                "",
                java.util.Map.of(), "", ""
        );

        SmtpRelayClient relayClient = new SmtpRelayClient(
                new SmtpRelayConfig(config.hostname(), config.relayHost(), config.relayPort()));
        proxyServer = new SmtpProxyServer(config, relayClient, null, null, null, null);

        proxyThread = new Thread(() -> {
            try {
                proxyServer.start();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (Throwable t) {
                System.err.println("Proxy start failed:");
                t.printStackTrace(System.err);
            }
        }, "smtp-proxy-test");
        proxyThread.start();

        waitForPort(13525);
        waitForPort(13587);
    }

    private static void waitForPort(int port) throws InterruptedException {
        long deadline = System.currentTimeMillis() + 10_000;
        while (System.currentTimeMillis() < deadline) {
            try (Socket s = new Socket("localhost", port)) {
                return;
            } catch (Exception e) {
                Thread.sleep(50);
            }
        }
        throw new IllegalStateException("Proxy port " + port + " never became ready");
    }

    @AfterAll
    static void stopProxy() {
        proxyServer.shutdown();
        proxyThread.interrupt();
    }

    @Test
    void starttlsAdvertisedInEhloBeforeTls() throws Exception {
        try (Socket socket = new Socket("localhost", 13525);
             BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream()));
             BufferedWriter writer = new BufferedWriter(new OutputStreamWriter(socket.getOutputStream()))) {

            // Read greeting
            String greeting = reader.readLine();
            assertThat(greeting).startsWith("220");

            // Send EHLO
            writer.write("EHLO test\r\n");
            writer.flush();

            // Read multiline EHLO response, collect capabilities
            StringBuilder ehlo = new StringBuilder();
            String line;
            do {
                line = reader.readLine();
                ehlo.append(line).append("\n");
            } while (line != null && line.length() > 3 && line.charAt(3) == '-');

            assertThat(ehlo.toString()).contains("STARTTLS");

            writer.write("QUIT\r\n");
            writer.flush();
        }
    }

    @Test
    void starttlsUpgradeAndMessageDelivery() throws Exception {
        greenMail.setUser("starttls-rcpt@example.com", "password");

        Properties props = new Properties();
        props.put("mail.smtp.host", "localhost");
        props.put("mail.smtp.port", "13525");
        props.put("mail.smtp.starttls.enable", "true");
        props.put("mail.smtp.starttls.required", "true");
        props.put("mail.smtp.ssl.trust", "*");
        props.put("mail.smtp.ssl.checkserveridentity", "false");

        Session session = Session.getInstance(props);
        MimeMessage message = new MimeMessage(session);
        message.setFrom(new InternetAddress("sender@example.com"));
        message.addRecipient(Message.RecipientType.TO, new InternetAddress("starttls-rcpt@example.com"));
        message.setSubject("STARTTLS test");
        message.setText("This message was sent over STARTTLS.");

        Transport.send(message);

        Thread.sleep(1000);

        MimeMessage[] messages = greenMail.getReceivedMessages();
        assertThat(messages).hasSizeGreaterThanOrEqualTo(1);
        boolean found = false;
        for (MimeMessage m : messages) {
            if ("STARTTLS test".equals(m.getSubject())) {
                found = true;
                break;
            }
        }
        assertThat(found).isTrue();
    }

    @Test
    void implicitTlsMessageDelivery() throws Exception {
        greenMail.setUser("implicit-rcpt@example.com", "password");

        Properties props = new Properties();
        props.put("mail.smtp.host", "localhost");
        props.put("mail.smtp.port", "13587");
        props.put("mail.smtp.ssl.enable", "true");
        props.put("mail.smtp.ssl.trust", "*");
        props.put("mail.smtp.ssl.checkserveridentity", "false");

        Session session = Session.getInstance(props);
        MimeMessage message = new MimeMessage(session);
        message.setFrom(new InternetAddress("sender@example.com"));
        message.addRecipient(Message.RecipientType.TO, new InternetAddress("implicit-rcpt@example.com"));
        message.setSubject("Implicit TLS test");
        message.setText("This message was sent over implicit TLS.");

        Transport.send(message);

        Thread.sleep(1000);

        MimeMessage[] messages = greenMail.getReceivedMessages();
        assertThat(messages).hasSizeGreaterThanOrEqualTo(1);
        boolean found = false;
        for (MimeMessage m : messages) {
            if ("Implicit TLS test".equals(m.getSubject())) {
                found = true;
                break;
            }
        }
        assertThat(found).isTrue();
    }

    @Test
    void starttlsNotAdvertisedAfterTlsActive() throws Exception {
        SSLContext sslCtx = trustAllSslContext();
        SSLSocketFactory factory = sslCtx.getSocketFactory();

        try (Socket plain = new Socket("localhost", 13525);
             BufferedReader reader = new BufferedReader(new InputStreamReader(plain.getInputStream()));
             BufferedWriter writer = new BufferedWriter(new OutputStreamWriter(plain.getOutputStream()))) {

            reader.readLine(); // 220 greeting

            // First EHLO — should advertise STARTTLS
            writer.write("EHLO test\r\n");
            writer.flush();
            String ehlo1 = readFullResponse(reader);
            assertThat(ehlo1).contains("STARTTLS");

            // Issue STARTTLS
            writer.write("STARTTLS\r\n");
            writer.flush();
            String startTlsResp = reader.readLine();
            assertThat(startTlsResp).startsWith("220");

            // Upgrade to TLS
            SSLSocket sslSocket = (SSLSocket) factory.createSocket(
                    plain, "localhost", 13525, true);
            sslSocket.startHandshake();

            BufferedReader tlsReader = new BufferedReader(
                    new InputStreamReader(sslSocket.getInputStream()));
            BufferedWriter tlsWriter = new BufferedWriter(
                    new OutputStreamWriter(sslSocket.getOutputStream()));

            // Second EHLO over TLS — should NOT advertise STARTTLS
            tlsWriter.write("EHLO test-tls\r\n");
            tlsWriter.flush();
            String ehlo2 = readFullResponse(tlsReader);
            assertThat(ehlo2).doesNotContain("STARTTLS");

            tlsWriter.write("QUIT\r\n");
            tlsWriter.flush();
        }
    }

    @Test
    void starttlsRejectedWhenAlreadyActive() throws Exception {
        SSLContext sslCtx = trustAllSslContext();
        SSLSocketFactory factory = sslCtx.getSocketFactory();

        try (Socket plain = new Socket("localhost", 13525);
             BufferedReader reader = new BufferedReader(new InputStreamReader(plain.getInputStream()));
             BufferedWriter writer = new BufferedWriter(new OutputStreamWriter(plain.getOutputStream()))) {

            reader.readLine(); // greeting

            writer.write("EHLO test\r\n");
            writer.flush();
            readFullResponse(reader);

            writer.write("STARTTLS\r\n");
            writer.flush();
            String resp = reader.readLine();
            assertThat(resp).startsWith("220");

            SSLSocket sslSocket = (SSLSocket) factory.createSocket(
                    plain, "localhost", 13525, true);
            sslSocket.startHandshake();

            BufferedReader tlsReader = new BufferedReader(
                    new InputStreamReader(sslSocket.getInputStream()));
            BufferedWriter tlsWriter = new BufferedWriter(
                    new OutputStreamWriter(sslSocket.getOutputStream()));

            tlsWriter.write("EHLO test-tls\r\n");
            tlsWriter.flush();
            readFullResponse(tlsReader);

            // Try STARTTLS again — should be rejected
            tlsWriter.write("STARTTLS\r\n");
            tlsWriter.flush();
            String rejected = tlsReader.readLine();
            assertThat(rejected).startsWith("503");

            tlsWriter.write("QUIT\r\n");
            tlsWriter.flush();
        }
    }

    private static String readFullResponse(BufferedReader reader) throws Exception {
        StringBuilder sb = new StringBuilder();
        String line;
        do {
            line = reader.readLine();
            if (line == null) break;
            sb.append(line).append("\n");
        } while (line.length() > 3 && line.charAt(3) == '-');
        return sb.toString();
    }

    private static SSLContext trustAllSslContext() throws Exception {
        TrustManager[] trustAll = { new X509TrustManager() {
            @Override public void checkClientTrusted(X509Certificate[] chain, String authType) {}
            @Override public void checkServerTrusted(X509Certificate[] chain, String authType) {}
            @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        }};
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, trustAll, null);
        return ctx;
    }
}
