package com.smtpproxy.proxy;

import com.icegreen.greenmail.junit5.GreenMailExtension;
import com.icegreen.greenmail.util.ServerSetup;
import com.smtpproxy.common.relay.SmtpRelayClient;
import com.smtpproxy.common.relay.SmtpRelayConfig;
import jakarta.mail.Message;
import jakarta.mail.MessagingException;
import jakarta.mail.Session;
import jakarta.mail.Transport;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.util.Properties;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Phase 1 end-to-end integration test.
 *
 * <p>Topology:
 * <pre>
 *   [Test SMTP client]  →  [SmtpProxyServer :12525]  →  [GreenMail :12526]
 * </pre>
 *
 * Verifies that a clean message passes through the proxy and arrives in GreenMail.
 */
class SmtpProxyIntegrationTest {

    /** GreenMail acts as the upstream MTA receiving relayed messages. */
    @RegisterExtension
    static GreenMailExtension greenMail = new GreenMailExtension(
            new ServerSetup(12526, "localhost", ServerSetup.PROTOCOL_SMTP));

    private static SmtpProxyServer proxyServer;
    private static Thread proxyThread;

    @BeforeAll
    static void startProxy() throws Exception {
        // Wire config to point at GreenMail as the upstream
        ProxyConfig config = new ProxyConfig(
                "localhost",
                12525,   // SMTP port
                12587,   // submission port (unused in this test)
                "localhost",
                12526,   // relay to GreenMail
                "", 0,   // outbound relay (same as inbound)
                26_214_400L,
                java.nio.file.Path.of(System.getProperty("java.io.tmpdir")),
                "test-customer",
                false,   // TLS disabled for plaintext integration test
                null,
                null,
                false,
                null,    // policy file
                "",       // policy api url
                60L,
                java.nio.file.Path.of(System.getProperty("java.io.tmpdir")),
                0,
                "",
                "",
                java.util.Map.of(), "", ""
        );

        SmtpRelayClient relayClient = new SmtpRelayClient(
                new SmtpRelayConfig(config.hostname(), config.relayHost(), config.relayPort()));
        proxyServer = new SmtpProxyServer(config, relayClient, null, null, null, null);

        proxyThread = Thread.ofVirtual().start(() -> {
            try {
                proxyServer.start();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });

        // Give the server a moment to bind
        Thread.sleep(500);
    }

    @AfterAll
    static void stopProxy() {
        proxyServer.shutdown();
        proxyThread.interrupt();
    }

    @Test
    void cleanMessagePassesThroughProxy() throws Exception {
        greenMail.setUser("recipient@example.com", "password");

        sendTestEmail(
                "sender@example.com",
                "recipient@example.com",
                "Integration test",
                "This is a test message from the proxy integration test."
        );

        // Allow relay to complete
        Thread.sleep(1000);

        MimeMessage[] messages = greenMail.getReceivedMessages();
        assertThat(messages).hasSize(1);
        assertThat(messages[0].getSubject()).isEqualTo("Integration test");
        assertThat(messages[0].getFrom()[0].toString()).contains("sender@example.com");
        // Our trace header: client address, our host, protocol, the single recipient.
        assertThat(messages[0].getHeader("Received")).anySatisfy(r -> assertThat(r)
                .contains("([127.0.0.1])").contains("by localhost (smtp-proxy) with ESMTP")
                .contains("for <recipient@example.com>"));
    }

    @Test
    void multipleRecipientsAllDelivered() throws Exception {
        greenMail.setUser("alice@example.com", "password");
        greenMail.setUser("bob@example.com", "password");

        sendTestEmail(
                "sender@example.com",
                "alice@example.com,bob@example.com",
                "Multi-recipient test",
                "This should go to both Alice and Bob."
        );

        Thread.sleep(1000);

        MimeMessage[] messages = greenMail.getReceivedMessages();
        assertThat(messages).hasSizeGreaterThanOrEqualTo(2);
    }

    private static void sendTestEmail(String from, String to, String subject, String body)
            throws MessagingException {
        Properties props = new Properties();
        props.put("mail.smtp.host", "localhost");
        props.put("mail.smtp.port", "12525");

        Session session = Session.getInstance(props);
        MimeMessage message = new MimeMessage(session);
        message.setFrom(new InternetAddress(from));

        for (String recipient : to.split(",")) {
            message.addRecipient(Message.RecipientType.TO, new InternetAddress(recipient.trim()));
        }
        message.setSubject(subject);
        message.setText(body);

        Transport.send(message);
    }
}
