package com.smtpproxy.policy;

import com.smtpproxy.common.ai.AiCategory;
import com.smtpproxy.common.ai.AiSeverity;
import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.model.PolicyAction;
import com.smtpproxy.common.model.PolicyRule;
import com.smtpproxy.common.model.PolicyRule.RuleCondition;
import com.smtpproxy.common.model.PolicyRule.SenderNotice;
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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SenderNotifierTest {

    @TempDir
    Path tmp;

    private static final CustomerPolicy.DomainsConfig DOMAINS =
            new CustomerPolicy.DomainsConfig(List.of("acme.test"), List.of("acme.test"));

    private static PolicyRule rule(MailDirection dir, PolicyAction action, SenderNotice notice, String reason,
                                   List<AiCategory> categories) {
        return new PolicyRule("r", dir, RuleCondition.AI_FINDING, null, null, action, null, null, null,
                false, null, null, categories, 0.7, notice, reason);
    }

    private static ScanResult.AiFinding finding(AiCategory c, double confidence) {
        return new ScanResult.AiFinding("ai", List.of(
                new ScanResult.AiFinding.Finding(c, confidence, AiSeverity.HIGH, "model text, never sent to the sender")));
    }

    private static PolicyDecision decision(PolicyRule rule, ScanResult result) {
        return new PolicyDecision(rule.action(), rule, List.of(result), false, null, null, null, DOMAINS);
    }

    private static EmailEnvelope envelope(MailDirection dir, String sender) {
        return new EmailEnvelope("acme", dir, sender, List.of("buyer@customer.test"), "<m@x>", 10, Instant.now());
    }

    private Path message(String headers) throws IOException {
        Path f = tmp.resolve("m.eml");
        Files.writeString(f, headers + "\r\n\r\nbody\r\n");
        return f;
    }

    @Test
    void reasonNoticeGoesToTheOwnSenderWithAFixedSentenceAndTheSubject() throws Exception {
        CapturingRelay relay = new CapturingRelay();
        SenderNotifier n = new SenderNotifier(relay, "postmaster@proxy.test", tmp);
        PolicyRule r = rule(MailDirection.OUTBOUND, PolicyAction.QUARANTINE, SenderNotice.REASON, null,
                List.of(AiCategory.UNAPPROVED_PRICING));
        boolean sent = n.notifyQuarantined(envelope(MailDirection.OUTBOUND, "alex@acme.test"),
                message("From: alex@acme.test\r\nSubject: Re: quote\r\n for 40 seats"),
                decision(r, finding(AiCategory.UNAPPROVED_PRICING, 0.9)), "q-123").get(5, TimeUnit.SECONDS);

        assertThat(sent).isTrue();
        assertThat(relay.envelopes.getFirst().recipients()).containsExactly("alex@acme.test");
        assertThat(relay.envelopes.getFirst().direction()).isEqualTo(MailDirection.INBOUND);
        String body = relay.bodies.getFirst();
        assertThat(body).contains("Subject: Held for review: Re: quote for 40 seats\r\n")
                .contains("Reference: q-123")
                .contains("Why: it quotes a price, discount or term that is not on the approved price list.")
                .doesNotContain("model text");
    }

    @Test
    void genericNoticeGivesNoReason() throws Exception {
        CapturingRelay relay = new CapturingRelay();
        SenderNotifier n = new SenderNotifier(relay, "postmaster@proxy.test", tmp);
        PolicyRule r = rule(MailDirection.OUTBOUND, PolicyAction.QUARANTINE, SenderNotice.GENERIC, null,
                List.of(AiCategory.SOURCE_CODE_LEAK));
        n.notifyQuarantined(envelope(MailDirection.OUTBOUND, "chris@acme.test"), message("Subject: config"),
                decision(r, finding(AiCategory.SOURCE_CODE_LEAK, 0.95)), "q-9").get(5, TimeUnit.SECONDS);

        assertThat(relay.bodies.getFirst()).contains("held for review by your security team")
                .doesNotContain("Why:").doesNotContain("source code");
    }

    @Test
    void nobodyOutsideTheTenantInboundOrBecIsEverTold() throws Exception {
        CapturingRelay relay = new CapturingRelay();
        SenderNotifier n = new SenderNotifier(relay, "postmaster@proxy.test", tmp);
        PolicyRule any = rule(MailDirection.ANY, PolicyAction.QUARANTINE, SenderNotice.REASON, null, List.of());
        Path msg = message("Subject: x");
        ScanResult pricing = finding(AiCategory.UNAPPROVED_PRICING, 0.9);

        // external sender (backscatter), null sender, unknown domains
        assertThat(n.notifyQuarantined(envelope(MailDirection.OUTBOUND, "x@elsewhere.test"), msg,
                decision(any, pricing), "q").get()).isFalse();
        assertThat(n.notifyQuarantined(envelope(MailDirection.OUTBOUND, ""), msg,
                decision(any, pricing), "q").get()).isFalse();
        assertThat(n.notifyQuarantined(envelope(MailDirection.OUTBOUND, "alex@acme.test"), msg,
                new PolicyDecision(PolicyAction.QUARANTINE, any, List.of(pricing), false, null), "q").get()).isFalse();
        // an ANY rule matching inbound mail
        assertThat(n.notifyQuarantined(envelope(MailDirection.INBOUND, "alex@acme.test"), msg,
                decision(any, pricing), "q").get()).isFalse();
        // a business email compromise finding: the sender may be the attacker
        assertThat(n.notifyQuarantined(envelope(MailDirection.OUTBOUND, "alex@acme.test"), msg,
                decision(any, finding(AiCategory.BEC_ACCOUNT_TAKEOVER, 0.9)), "q").get()).isFalse();
        assertThat(relay.envelopes).isEmpty();
    }

    @Test
    void rejectTextCarriesTheReasonOnlyForReason() {
        PolicyRule reason = rule(MailDirection.OUTBOUND, PolicyAction.REJECT, SenderNotice.REASON,
                "Prices must come from the price list – ask Sales Ops.", List.of(AiCategory.UNAPPROVED_PRICING));
        EmailEnvelope out = envelope(MailDirection.OUTBOUND, "alex@acme.test");
        assertThat(SenderNotifier.rejectText(out, decision(reason, finding(AiCategory.UNAPPROVED_PRICING, 0.9)),
                "Message rejected by security policy"))
                .isEqualTo("Message rejected by security policy: Prices must come from the price list ? ask Sales Ops. "
                        + "Correct it and send again");

        PolicyRule none = rule(MailDirection.OUTBOUND, PolicyAction.REJECT, SenderNotice.NONE, null, List.of());
        assertThat(SenderNotifier.rejectText(out, decision(none, finding(AiCategory.TONE, 0.9)), "No"))
                .isEqualTo("No");
    }

    @Test
    void builtInReasonNamesOnlyTheCategoriesTheRuleAccepts() {
        PolicyRule r = rule(MailDirection.OUTBOUND, PolicyAction.REJECT, SenderNotice.REASON, null,
                List.of(AiCategory.TONE));
        ScanResult both = new ScanResult.AiFinding("ai", List.of(
                new ScanResult.AiFinding.Finding(AiCategory.TONE, 0.8, AiSeverity.MEDIUM, "x"),
                new ScanResult.AiFinding.Finding(AiCategory.OFF_BRAND, 0.9, AiSeverity.LOW, "y")));
        assertThat(SenderNotifier.reason(decision(r, both)))
                .isEqualTo("its tone may come across as hostile or unprofessional");
    }

    @Test
    void ruleValidation() {
        assertThatThrownBy(() -> rule(MailDirection.INBOUND, PolicyAction.QUARANTINE, SenderNotice.GENERIC, null,
                List.of(AiCategory.PHISHING))).hasMessageContaining("INBOUND");
        assertThatThrownBy(() -> rule(MailDirection.OUTBOUND, PolicyAction.TAG_AND_FORWARD, SenderNotice.REASON,
                null, List.of())).hasMessageContaining("QUARANTINE and REJECT");
        assertThatThrownBy(() -> rule(MailDirection.OUTBOUND, PolicyAction.QUARANTINE, SenderNotice.REASON, null,
                List.of(AiCategory.BEC_ACCOUNT_TAKEOVER))).hasMessageContaining("attacker");
        assertThatThrownBy(() -> rule(MailDirection.OUTBOUND, PolicyAction.QUARANTINE, SenderNotice.GENERIC,
                "why", List.of())).hasMessageContaining("needs notifySender: REASON");
        assertThatThrownBy(() -> rule(MailDirection.OUTBOUND, PolicyAction.REJECT, SenderNotice.REASON,
                "a\r\nb", List.of())).hasMessageContaining("one line");
        assertThat(rule(MailDirection.OUTBOUND, PolicyAction.QUARANTINE, null, null, List.of()).notifySender())
                .isEqualTo(SenderNotice.NONE);
    }

    @Test
    void subjectIsReadUnfoldedAndAbsentIsNull() throws Exception {
        assertThat(SenderNotifier.originalSubject(message("To: a@b\r\nSubject: =?UTF-8?B?w6l0w6k=?=\r\n\tsuite"))).isEqualTo("=?UTF-8?B?w6l0w6k=?= suite");
        assertThat(SenderNotifier.originalSubject(message("To: a@b"))).isNull();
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
