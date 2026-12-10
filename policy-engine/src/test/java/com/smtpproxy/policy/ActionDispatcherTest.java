package com.smtpproxy.policy;

import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.model.PolicyAction;
import com.smtpproxy.common.model.PolicyRule;
import com.smtpproxy.common.model.PolicyRule.RuleCondition;
import com.smtpproxy.common.model.ScanResult;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;

import static org.assertj.core.api.Assertions.assertThat;

class ActionDispatcherTest {

    @TempDir
    Path tmp;

    private RecordingRelay relay;
    private InMemoryQuarantineStore quarantine;
    private RecordingWebhook webhook;
    private RecordingNotifier notifier;
    private ActionDispatcher dispatcher;

    private EmailEnvelope envelope;
    private Path dataFile;

    @BeforeEach
    void setUp() throws IOException {
        relay = new RecordingRelay();
        quarantine = new InMemoryQuarantineStore(tmp.resolve("quarantine"));
        webhook = new RecordingWebhook();
        notifier = new RecordingNotifier(relay, tmp);
        dispatcher = new ActionDispatcher(relay, quarantine, webhook, notifier);

        envelope = new EmailEnvelope("cust-1", MailDirection.INBOUND, "sender@example.com",
                List.of("rcpt@example.com"), "<id@x>", 100L, Instant.now());
        dataFile = tmp.resolve("msg.eml");
        Files.writeString(dataFile, "Subject: hi\r\n\r\nBody\r\n");
    }

    @Test
    void allowDispatchesRelayWithNoExtraHeaders() {
        PolicyDecision decision = PolicyDecision.allow(List.of(new ScanResult.Clean("clamav")));
        ActionOutcome outcome = dispatcher.dispatch(envelope, dataFile, decision);

        assertThat(outcome.smtpCode()).isEqualTo(250);
        assertThat(relay.calls).hasSize(1);
        assertThat(relay.calls.get(0).headers).isEmpty();
    }

    @Test
    void rejectReturnsConfiguredCodeAndMessage() {
        PolicyRule rule = new PolicyRule("block", null, RuleCondition.MALWARE_FOUND,
                null, null, PolicyAction.REJECT, 554, "Virus blocked",
                null, false, null, null);
        PolicyDecision decision = new PolicyDecision(PolicyAction.REJECT, rule,
                List.of(new ScanResult.MalwareFound("clamav", "Eicar")), false, null);

        ActionOutcome outcome = dispatcher.dispatch(envelope, dataFile, decision);
        assertThat(outcome.smtpCode()).isEqualTo(554);
        assertThat(outcome.smtpMessage()).isEqualTo("Virus blocked");
        assertThat(relay.calls).isEmpty();
    }

    @Test
    void quarantineStoresMessageAndAccepts() {
        PolicyRule rule = new PolicyRule("hold", null, RuleCondition.PII_DETECTED,
                null, null, PolicyAction.QUARANTINE, null, null, null, false, null, null);
        PolicyDecision decision = new PolicyDecision(PolicyAction.QUARANTINE, rule,
                List.of(new ScanResult.PiiDetected("presidio", List.of("CREDIT_CARD"), 0.95)),
                false, null);

        ActionOutcome outcome = dispatcher.dispatch(envelope, dataFile, decision);
        assertThat(outcome.smtpCode()).isEqualTo(250);
        assertThat(outcome.quarantineId()).isNotBlank();
        assertThat(quarantine.size()).isEqualTo(1);
        assertThat(relay.calls).isEmpty();
    }

    @Test
    void quarantinePassesPolicyRetentionAndNotifiesAdmin() {
        PolicyRule rule = new PolicyRule("hold", null, RuleCondition.PII_DETECTED,
                null, null, PolicyAction.QUARANTINE, null, null, null, false, null, null);
        PolicyDecision decision = new PolicyDecision(PolicyAction.QUARANTINE, rule,
                List.of(new ScanResult.PiiDetected("presidio", List.of("CREDIT_CARD"), 0.95)),
                false, null, null, new CustomerPolicy.QuarantineConfig(7, "sec@example.com"));

        ActionOutcome outcome = dispatcher.dispatch(envelope, dataFile, decision);

        InMemoryQuarantineStore.Entry entry = quarantine.get(outcome.quarantineId());
        assertThat(entry.retention()).isEqualTo(Duration.ofDays(7));
        assertThat(notifier.calls).containsExactly("sec@example.com:" + outcome.quarantineId());
    }

    @Test
    void quarantineWithoutPolicySettingsUsesDefaultRetentionAndNoNotice() {
        PolicyDecision noConfig = new PolicyDecision(PolicyAction.QUARANTINE, null,
                List.of(new ScanResult.MalwareFound("clamav", "x")), false, null);
        PolicyDecision zeroDays = new PolicyDecision(PolicyAction.QUARANTINE, null,
                List.of(new ScanResult.MalwareFound("clamav", "x")), false, null, null,
                new CustomerPolicy.QuarantineConfig(0, null));

        String id1 = dispatcher.dispatch(envelope, dataFile, noConfig).quarantineId();
        String id2 = dispatcher.dispatch(envelope, dataFile, zeroDays).quarantineId();

        assertThat(quarantine.get(id1).retention()).isNull();
        assertThat(quarantine.get(id2).retention()).isNull();
        assertThat(notifier.calls).isEmpty();
    }

    @Test
    void tagAndForwardInjectsHeaderAndRelays() {
        PolicyRule rule = new PolicyRule("tag", null, RuleCondition.PII_DETECTED,
                null, null, PolicyAction.TAG_AND_FORWARD, null, null,
                "X-PII-Detected: true", false, null, null);
        PolicyDecision decision = new PolicyDecision(PolicyAction.TAG_AND_FORWARD, rule,
                List.of(new ScanResult.PiiDetected("presidio", List.of("EMAIL_ADDRESS"), 0.9)),
                false, null);

        ActionOutcome outcome = dispatcher.dispatch(envelope, dataFile, decision);
        assertThat(outcome.smtpCode()).isEqualTo(250);
        assertThat(relay.calls).hasSize(1);
        assertThat(relay.calls.get(0).headers).contains("X-PII-Detected: true");
        assertThat(relay.calls.get(0).headers.stream().anyMatch(h -> h.startsWith("X-SmtpProxy-Scan:"))).isTrue();
    }

    @Test
    void webhookFiredWhenDecisionRequests() {
        PolicyRule rule = new PolicyRule("alert", null, RuleCondition.MALWARE_FOUND,
                null, null, PolicyAction.REJECT, 550, "no", null,
                true, "https://hooks.example/x", null);
        PolicyDecision decision = new PolicyDecision(PolicyAction.REJECT, rule,
                List.of(new ScanResult.MalwareFound("clamav", "x")), true, "https://hooks.example/x");

        dispatcher.dispatch(envelope, dataFile, decision);
        assertThat(webhook.invocations).hasSize(1);
        assertThat(webhook.invocations.get(0)).isEqualTo("https://hooks.example/x");
    }

    @Test
    void relayFailureProducesTemporaryFailure() {
        relay.failNext = true;
        PolicyDecision decision = PolicyDecision.allow(List.of(new ScanResult.Clean("clamav")));
        ActionOutcome outcome = dispatcher.dispatch(envelope, dataFile, decision);
        assertThat(outcome.smtpCode()).isEqualTo(451);
    }

    // ----- Test doubles -----

    private static class RecordingRelay implements MessageRelay {
        record Call(EmailEnvelope envelope, Path dataFile, List<String> headers) {}
        final List<Call> calls = new ArrayList<>();
        boolean failNext = false;

        @Override
        public void relay(EmailEnvelope envelope, Path dataFile, List<String> extraHeaders) throws IOException {
            if (failNext) throw new IOException("simulated relay failure");
            calls.add(new Call(envelope, dataFile, List.copyOf(extraHeaders)));
        }
    }

    private static class RecordingNotifier extends QuarantineNotifier {
        final List<String> calls = new ArrayList<>();

        RecordingNotifier(MessageRelay relay, Path tmp) {
            super(relay, "postmaster@proxy.test", tmp);
        }

        @Override
        public CompletableFuture<Void> notifyAsync(String adminAddress, EmailEnvelope quarantined,
                                                   String quarantineId, PolicyRule rule,
                                                   List<ScanResult> scanResults) {
            calls.add(adminAddress + ":" + quarantineId);
            return CompletableFuture.completedFuture(null);
        }
    }

    private static class RecordingWebhook extends WebhookNotifier {
        final List<String> invocations = new ArrayList<>();

        @Override
        public CompletableFuture<Void> notifyAsync(String url, EmailEnvelope envelope, PolicyDecision decision) {
            invocations.add(url);
            return CompletableFuture.completedFuture(null);
        }
    }
}
