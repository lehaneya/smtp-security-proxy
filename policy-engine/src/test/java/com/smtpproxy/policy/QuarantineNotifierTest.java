package com.smtpproxy.policy;

import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.model.PolicyAction;
import com.smtpproxy.common.model.PolicyRule;
import com.smtpproxy.common.model.PolicyRule.RuleCondition;
import com.smtpproxy.common.model.ScanResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

class QuarantineNotifierTest {

    @TempDir
    Path tmp;

    private final EmailEnvelope quarantined = new EmailEnvelope("acme", MailDirection.INBOUND,
            "bad@sender.test", List.of("alice@acme.test", "bob@acme.test"), "<m1@x>", 1234L,
            Instant.parse("2026-12-03T10:00:00Z"));
    private final PolicyRule rule = new PolicyRule("quarantine-pii", null, RuleCondition.PII_DETECTED,
            null, null, PolicyAction.QUARANTINE, null, null, null, false, null, null);

    @Test
    void sendsMetadataOnlyNoticeToAdminThroughInboundRelay() throws Exception {
        CapturingRelay relay = new CapturingRelay();
        QuarantineNotifier notifier = new QuarantineNotifier(relay, "postmaster@proxy.test", tmp);

        notifier.notifyAsync("sec@acme.test", quarantined, "q-123", rule,
                List.of(new ScanResult.PiiDetected("presidio", List.of("CREDIT_CARD"), 0.9)))
                .get(5, TimeUnit.SECONDS);

        assertThat(relay.envelopes).hasSize(1);
        EmailEnvelope notice = relay.envelopes.getFirst();
        assertThat(notice.direction()).isEqualTo(MailDirection.INBOUND);
        assertThat(notice.sender()).isEqualTo("postmaster@proxy.test");
        assertThat(notice.recipients()).containsExactly("sec@acme.test");
        assertThat(notice.customerId()).isEqualTo("acme");

        String body = relay.bodies.getFirst();
        assertThat(body).contains("Subject: [smtp-proxy] Message quarantined\r\n")
                .contains("To: sec@acme.test\r\n")
                .contains("Auto-Submitted: auto-generated\r\n")
                .contains("Quarantine id: q-123")
                .contains("bad@sender.test")
                .contains("alice@acme.test, bob@acme.test")
                .contains("quarantine-pii")
                .contains("CREDIT_CARD");
        // the temp file is removed after relaying
        try (var files = Files.list(tmp)) {
            assertThat(files).isEmpty();
        }
    }

    @Test
    void valuesCannotInjectHeadersOrLines() {
        QuarantineNotifier notifier = new QuarantineNotifier(new CapturingRelay(), "postmaster@proxy.test", tmp);
        PolicyRule evilRule = new PolicyRule("x\r\nBcc: evil@test", null, RuleCondition.MALWARE_FOUND,
                null, null, PolicyAction.QUARANTINE, null, null, null, false, null, null);

        String msg = notifier.buildMessage("sec@acme.test", quarantined, "q\r\n.\r\nQUIT", evilRule,
                List.of(new ScanResult.MalwareFound("clamav", "Sig\nX-Injected: 1")));

        assertThat(msg).doesNotContain("\r\nBcc:").doesNotContain("\nX-Injected").doesNotContain("\r\n.\r\n");
    }

    @Test
    void becNoticeNamesCategoryReasonAndAdvisesAPhoneCheck() {
        QuarantineNotifier notifier = new QuarantineNotifier(new CapturingRelay(), "postmaster@proxy.test", tmp);
        var finding = new ScanResult.AiFinding("ai", List.of(new ScanResult.AiFinding.Finding(
                com.smtpproxy.common.ai.AiCategory.BEC_IMPERSONATION, 0.93,
                com.smtpproxy.common.ai.AiSeverity.HIGH, "Gift card request; sender claims to be the CEO\nX: 1")));

        String msg = notifier.buildMessage("sec@acme.test", quarantined, "q-1", rule, List.of(finding));

        assertThat(msg).contains("ai: BEC_IMPERSONATION (confidence 0.93, HIGH): Gift card request; "
                        + "sender claims to be the CEO X: 1")
                .contains("by phone on a number you already have");

        String plain = notifier.buildMessage("sec@acme.test", quarantined, "q-2", rule,
                List.of(new ScanResult.MalwareFound("clamav", "Eicar")));
        assertThat(plain).doesNotContain("by phone");
    }

    @Test
    void relayFailureIsSwallowed() throws Exception {
        MessageRelay failing = (env, file, headers) -> { throw new IOException("upstream down"); };
        QuarantineNotifier notifier = new QuarantineNotifier(failing, "postmaster@proxy.test", tmp);

        notifier.notifyAsync("sec@acme.test", quarantined, "q-1", rule, List.of())
                .get(5, TimeUnit.SECONDS);   // completes normally
    }

    private static class CapturingRelay implements MessageRelay {
        final List<EmailEnvelope> envelopes = new ArrayList<>();
        final List<String> bodies = new ArrayList<>();

        @Override
        public synchronized void relay(EmailEnvelope envelope, Path dataFile, List<String> extraHeaders)
                throws IOException {
            envelopes.add(envelope);
            bodies.add(Files.readString(dataFile));
        }
    }
}
