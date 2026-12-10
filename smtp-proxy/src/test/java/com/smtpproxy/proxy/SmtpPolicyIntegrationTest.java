package com.smtpproxy.proxy;

import com.icegreen.greenmail.junit5.GreenMailExtension;
import com.icegreen.greenmail.util.ServerSetup;
import com.smtpproxy.common.engine.ScanEngine;
import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.relay.SmtpRelayClient;
import com.smtpproxy.common.relay.SmtpRelayConfig;
import com.smtpproxy.common.model.PolicyAction;
import com.smtpproxy.common.model.PolicyRule;
import com.smtpproxy.common.model.PolicyRule.RuleCondition;
import com.smtpproxy.common.model.ScanRequest;
import com.smtpproxy.common.model.ScanResult;
import com.smtpproxy.policy.ActionDispatcher;
import com.smtpproxy.policy.InMemoryQuarantineStore;
import com.smtpproxy.policy.PolicyEvaluator;
import com.smtpproxy.policy.QuarantineNotifier;
import com.smtpproxy.policy.PolicyHolder;
import com.smtpproxy.policy.WebhookNotifier;
import com.smtpproxy.scan.ScanOrchestrator;
import jakarta.mail.MessagingException;
import jakarta.mail.Session;
import jakarta.mail.Transport;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Phase 4 end-to-end policy + action integration test.
 *
 * <p>Topology:
 * <pre>
 *   [Test client]  →  [SmtpProxyServer :14525 (policy active)]  →  [GreenMail :14526]
 * </pre>
 *
 * <p>The test mutates the verdict of a stub scan engine and the active rule list to
 * exercise REJECT, QUARANTINE, TAG_AND_FORWARD, and ALLOW in a single proxy lifecycle.
 */
class SmtpPolicyIntegrationTest {

    @RegisterExtension
    static GreenMailExtension greenMail = new GreenMailExtension(
            new ServerSetup(14526, "localhost", ServerSetup.PROTOCOL_SMTP));

    /** A second upstream that only a policy {@code relay} block points at. */
    @RegisterExtension
    static GreenMailExtension tenantMta = new GreenMailExtension(
            new ServerSetup(14528, "localhost", ServerSetup.PROTOCOL_SMTP));

    private static SmtpProxyServer proxyServer;
    private static Thread proxyThread;
    private static StubScanEngine stubEngine;
    private static PolicyHolder policyHolder;
    private static InMemoryQuarantineStore quarantineStore;

    @BeforeAll
    static void startProxy() throws Exception {
        Path tmp = Files.createTempDirectory("smtp-policy-it");
        ProxyConfig config = new ProxyConfig(
                "localhost", 14525, 14587, "localhost", 14526, "", 0,
                26_214_400L, tmp, "policy-test",
                false, null, null, false,
                null, "", 60L, tmp.resolve("quarantine"), 0, "", "",
                java.util.Map.of(), "", "");

        SmtpRelayClient relayClient = new SmtpRelayClient(
                new SmtpRelayConfig(config.hostname(), config.relayHost(), config.relayPort()));
        stubEngine = new StubScanEngine();
        ScanOrchestrator orchestrator = new ScanOrchestrator(List.of(stubEngine), Duration.ofSeconds(5));

        policyHolder = new PolicyHolder(allowAllPolicy());
        PolicyEvaluator evaluator = new PolicyEvaluator();
        quarantineStore = new InMemoryQuarantineStore(tmp.resolve("quarantine"));
        PolicyHolder holder = policyHolder;
        ActionDispatcher dispatcher = new ActionDispatcher(
                // Same wiring as SmtpProxyApplication: policy relay first, then env.
                new SmtpClientMessageRelay(holder::current, config.hostname(), relayClient, null),
                quarantineStore,
                new WebhookNotifier(),
                new QuarantineNotifier(
                        new SmtpClientMessageRelay(holder::current, config.hostname(), relayClient, null),
                        config.effectiveNotificationFrom(), tmp));

        proxyServer = new SmtpProxyServer(config, relayClient, orchestrator,
                policyHolder, evaluator, dispatcher);
        proxyThread = Thread.ofVirtual().start(() -> {
            try {
                proxyServer.start();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        Thread.sleep(500);
    }

    @AfterAll
    static void stopProxy() {
        proxyServer.shutdown();
        proxyThread.interrupt();
    }

    @Test
    void cleanMessageIsRelayed() throws Exception {
        greenMail.purgeEmailFromAllMailboxes();
        stubEngine.verdict.set(new ScanResult.Clean("stub"));
        policyHolder.update(allowAllPolicy());

        sendTestEmail("alice@example.com", "Clean message");
        Thread.sleep(800);

        assertThat(greenMail.getReceivedMessages()).hasSize(1);
        assertThat(greenMail.getReceivedMessages()[0].getSubject()).isEqualTo("Clean message");
    }

    @Test
    void policyRelayBlockRoutesDeliveryWithoutRestart() throws Exception {
        greenMail.purgeEmailFromAllMailboxes();
        tenantMta.purgeEmailFromAllMailboxes();
        stubEngine.verdict.set(new ScanResult.Clean("stub"));
        try {
            // Env relay is :14526; the refreshed policy sends inbound mail to :14528 instead.
            policyHolder.update(policyWithRelay(
                    new CustomerPolicy.RelayConfig("localhost", 14528, false, false)));

            sendTestEmail("alice@example.com", "Routed by policy");
            Thread.sleep(800);

            assertThat(tenantMta.getReceivedMessages()).hasSize(1);
            assertThat(tenantMta.getReceivedMessages()[0].getSubject()).isEqualTo("Routed by policy");
            assertThat(greenMail.getReceivedMessages()).isEmpty();
        } finally {
            policyHolder.update(allowAllPolicy());
        }
    }

    @Test
    void noPolicyLoadedDefersWith451ThenRecovers() throws Exception {
        greenMail.purgeEmailFromAllMailboxes();
        stubEngine.verdict.set(new ScanResult.Clean("stub"));
        policyHolder.update(null);   // policy source configured, nothing valid loaded
        try {
            org.assertj.core.api.Assertions.assertThatThrownBy(
                            () -> sendTestEmail("carol@example.com", "Deferred"))
                    .isInstanceOf(MessagingException.class)
                    .hasMessageContaining("451");
            Thread.sleep(500);
            assertThat(greenMail.getReceivedMessages()).isEmpty();

            // policy arrives (e.g. via the refresher): the sender's retry goes through
            policyHolder.update(allowAllPolicy());
            sendTestEmail("carol@example.com", "Retried");
            Thread.sleep(800);
            assertThat(greenMail.getReceivedMessages()).hasSize(1);
            assertThat(greenMail.getReceivedMessages()[0].getSubject()).isEqualTo("Retried");
        } finally {
            policyHolder.update(allowAllPolicy());
        }
    }

    @Test
    void malwareIsRejectedWith554() throws Exception {
        greenMail.purgeEmailFromAllMailboxes();
        stubEngine.verdict.set(new ScanResult.MalwareFound("stub", "Eicar"));
        PolicyRule rule = new PolicyRule("block", null, RuleCondition.MALWARE_FOUND,
                null, null, PolicyAction.REJECT, 554, "Virus blocked",
                null, false, null, null);
        policyHolder.update(policyWith(rule));

        try {
            sendTestEmail("bob@example.com", "Has virus");
        } catch (MessagingException expected) {
            assertThat(expected.getMessage()).contains("554");
        }
        Thread.sleep(500);
        assertThat(greenMail.getReceivedMessages()).isEmpty();
    }

    @Test
    void piiIsQuarantined() throws Exception {
        greenMail.purgeEmailFromAllMailboxes();
        int before = quarantineStore.size();
        stubEngine.verdict.set(new ScanResult.PiiDetected("stub", List.of("CREDIT_CARD"), 0.95));
        PolicyRule rule = new PolicyRule("hold", null, RuleCondition.PII_DETECTED,
                null, null, PolicyAction.QUARANTINE, null, null, null, false, null, null);
        policyHolder.update(policyWith(rule));

        sendTestEmail("carol@example.com", "Sensitive");
        Thread.sleep(800);

        assertThat(greenMail.getReceivedMessages()).isEmpty();
        assertThat(quarantineStore.size()).isEqualTo(before + 1);
    }

    @Test
    void quarantineUsesPolicyRetentionAndNotifiesAdminViaTenantRelay() throws Exception {
        greenMail.purgeEmailFromAllMailboxes();
        tenantMta.purgeEmailFromAllMailboxes();
        stubEngine.verdict.set(new ScanResult.PiiDetected("stub", List.of("CREDIT_CARD"), 0.95));
        PolicyRule rule = new PolicyRule("hold-pii", null, RuleCondition.PII_DETECTED,
                null, null, PolicyAction.QUARANTINE, null, null, null, false, null, null);
        CustomerPolicy base = policyWithRelay(
                new CustomerPolicy.RelayConfig("localhost", 14528, false, false), rule);
        try {
            policyHolder.update(new CustomerPolicy(base.customerId(), base.version(), base.updatedAt(),
                    base.scanning(), base.rules(), base.relay(), null,
                    new CustomerPolicy.QuarantineConfig(7, "security@tenant.test"), null, null, null));

            sendTestEmail("erin@example.com", "Card inside");

            assertThat(tenantMta.waitForIncomingEmail(5_000, 1)).isTrue();
            var notice = tenantMta.getReceivedMessages()[0];
            assertThat(notice.getSubject()).isEqualTo("[smtp-proxy] Message quarantined");
            assertThat(notice.getAllRecipients()[0].toString()).isEqualTo("security@tenant.test");
            assertThat(notice.getFrom()[0].toString()).isEqualTo("postmaster@localhost");
            String text = ((String) notice.getContent()).replace("\r\n", "\n");
            assertThat(text).contains("hold-pii").contains("erin@example.com");
            String id = text.lines().filter(l -> l.startsWith("Quarantine id: "))
                    .findFirst().orElseThrow().substring("Quarantine id: ".length()).trim();

            assertThat(quarantineStore.get(id).retention()).isEqualTo(Duration.ofDays(7));
            assertThat(greenMail.getReceivedMessages()).isEmpty();   // original is held, not relayed
        } finally {
            policyHolder.update(allowAllPolicy());
        }
    }

    @Test
    void tagAndForwardInjectsHeader() throws Exception {
        greenMail.purgeEmailFromAllMailboxes();
        stubEngine.verdict.set(new ScanResult.PiiDetected("stub", List.of("EMAIL_ADDRESS"), 0.7));
        PolicyRule rule = new PolicyRule("tag", null, RuleCondition.PII_DETECTED,
                null, null, PolicyAction.TAG_AND_FORWARD, null, null,
                "X-PII-Detected: true", false, null, null);
        policyHolder.update(policyWith(rule));

        sendTestEmail("dave@example.com", "Tagged");
        Thread.sleep(800);

        var msgs = greenMail.getReceivedMessages();
        assertThat(msgs).hasSize(1);
        String[] headerValues = msgs[0].getHeader("X-PII-Detected");
        assertThat(headerValues).isNotNull();
        assertThat(headerValues[0]).isEqualTo("true");
    }

    private static void sendTestEmail(String recipient, String subject) throws MessagingException {
        Properties props = new Properties();
        props.put("mail.smtp.host", "localhost");
        props.put("mail.smtp.port", "14525");
        Session session = Session.getInstance(props);
        MimeMessage message = new MimeMessage(session);
        message.setFrom(new InternetAddress("sender@example.com"));
        message.addRecipient(jakarta.mail.Message.RecipientType.TO, new InternetAddress(recipient));
        message.setSubject(subject);
        message.setText("Body");
        Transport.send(message);
    }

    private static CustomerPolicy allowAllPolicy() {
        return policyWith();
    }

    private static CustomerPolicy policyWith(PolicyRule... rules) {
        return policyWithRelay(new CustomerPolicy.RelayConfig("localhost", 14526, false, false), rules);
    }

    private static CustomerPolicy policyWithRelay(CustomerPolicy.RelayConfig relay, PolicyRule... rules) {
        return new CustomerPolicy(
                "policy-test", 1, Instant.now(),
                new CustomerPolicy.ScanningConfig(
                        new CustomerPolicy.EngineConfig(true, Duration.ofSeconds(5)),
                        new CustomerPolicy.PresidioConfig(true, List.of(), 0.5, Duration.ofSeconds(5)),
                        new CustomerPolicy.EngineConfig(false, Duration.ofSeconds(5)),
                        new CustomerPolicy.TikaConfig(true, 10_000_000L, List.of())),
                List.of(rules),
                relay,
                null,
                new CustomerPolicy.QuarantineConfig(30, null),
                null, null, null
        );
    }

    private static class StubScanEngine implements ScanEngine {
        final AtomicReference<ScanResult> verdict =
                new AtomicReference<>(new ScanResult.Clean("stub"));

        @Override
        public String engineName() { return "stub"; }

        @Override
        public CompletableFuture<ScanResult> scan(ScanRequest request) {
            return CompletableFuture.completedFuture(verdict.get());
        }
    }
}
