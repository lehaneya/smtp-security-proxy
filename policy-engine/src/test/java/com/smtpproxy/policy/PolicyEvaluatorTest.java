package com.smtpproxy.policy;

import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.model.PolicyAction;
import com.smtpproxy.common.model.PolicyRule;
import com.smtpproxy.common.model.PolicyRule.RuleCondition;
import com.smtpproxy.common.model.ScanResult;
import com.smtpproxy.common.tls.TlsInfo;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class PolicyEvaluatorTest {

    private final PolicyEvaluator evaluator = new PolicyEvaluator();

    @Test
    void allCleanResultsYieldAllow() {
        CustomerPolicy policy = policyWith(
                rule("block-malware", RuleCondition.MALWARE_FOUND, PolicyAction.REJECT));
        PolicyDecision decision = evaluator.evaluate(policy,
                List.of(new ScanResult.Clean("clamav"), new ScanResult.Clean("presidio")),
                MailDirection.INBOUND);
        assertThat(decision.action()).isEqualTo(PolicyAction.ALLOW);
        assertThat(decision.matchedRule()).isNull();
    }

    @Test
    void malwareTriggersRejectRule() {
        CustomerPolicy policy = policyWith(
                rule("block-malware", RuleCondition.MALWARE_FOUND, PolicyAction.REJECT));
        PolicyDecision decision = evaluator.evaluate(policy,
                List.of(new ScanResult.MalwareFound("clamav", "Eicar-Test")),
                MailDirection.INBOUND);
        assertThat(decision.action()).isEqualTo(PolicyAction.REJECT);
        assertThat(decision.matchedRule().name()).isEqualTo("block-malware");
    }

    @Test
    void blockedMimeTypeMatchesOnlyBlockedMimeTypeRules() {
        List<ScanResult> results = List.of(new ScanResult.BlockedMimeType("tika", "application/x-msdownload"));

        PolicyDecision suspiciousOnly = evaluator.evaluate(
                policyWith(rule("suspicious", RuleCondition.SUSPICIOUS_CONTENT, PolicyAction.REJECT)),
                results, MailDirection.INBOUND);
        assertThat(suspiciousOnly.action()).isEqualTo(PolicyAction.ALLOW);

        PolicyDecision mimeRule = evaluator.evaluate(
                policyWith(rule("block-exe", RuleCondition.BLOCKED_MIME_TYPE, PolicyAction.REJECT)),
                results, MailDirection.INBOUND);
        assertThat(mimeRule.action()).isEqualTo(PolicyAction.REJECT);
        assertThat(mimeRule.matchedRule().name()).isEqualTo("block-exe");
    }

    @Test
    void suspiciousContentMatchesOnlySuspiciousContentRules() {
        // e.g. too many MIME parts for Tika to check
        List<ScanResult> results = List.of(new ScanResult.SuspiciousContent("tika", "Too many MIME parts"));

        PolicyDecision mimeOnly = evaluator.evaluate(
                policyWith(rule("block-exe", RuleCondition.BLOCKED_MIME_TYPE, PolicyAction.REJECT)),
                results, MailDirection.INBOUND);
        assertThat(mimeOnly.action()).isEqualTo(PolicyAction.ALLOW);

        PolicyDecision suspiciousRule = evaluator.evaluate(
                policyWith(rule("suspicious", RuleCondition.SUSPICIOUS_CONTENT, PolicyAction.QUARANTINE)),
                results, MailDirection.INBOUND);
        assertThat(suspiciousRule.action()).isEqualTo(PolicyAction.QUARANTINE);
        assertThat(suspiciousRule.matchedRule().name()).isEqualTo("suspicious");
        assertThat(suspiciousRule.deferForScanFailure()).isFalse();
    }

    @Test
    void engineFailureMatchesNoRuleAndDefers() {
        // An unreachable engine (#53): no rule matches, and the message must not be relayed.
        List<ScanResult> results = List.of(new ScanResult.Clean("tika"),
                new ScanResult.EngineFailed("clamav", "Connection refused"));

        PolicyDecision suspiciousRule = evaluator.evaluate(
                policyWith(rule("suspicious", RuleCondition.SUSPICIOUS_CONTENT, PolicyAction.QUARANTINE)),
                results, MailDirection.INBOUND);
        assertThat(suspiciousRule.action()).isEqualTo(PolicyAction.ALLOW);
        assertThat(suspiciousRule.deferForScanFailure()).isTrue();

        PolicyDecision tagged = evaluator.evaluate(
                policyWith(rule("tag-pii", RuleCondition.PII_DETECTED, PolicyAction.TAG_AND_FORWARD)),
                List.of(new ScanResult.PiiDetected("presidio", List.of("US_SSN"), 0.9),
                        new ScanResult.EngineFailed("clamav", "timeout")),
                MailDirection.INBOUND);
        assertThat(tagged.action()).isEqualTo(PolicyAction.TAG_AND_FORWARD);
        assertThat(tagged.deferForScanFailure()).as("tagging still relays unscanned mail").isTrue();
    }

    @Test
    void aiFailClosedWithoutASuspiciousContentRuleDefers() {
        // scanning.ai.failMode: CLOSED and the gateway is down: the AI engine reports SuspiciousContent.
        List<ScanResult> results = List.of(new ScanResult.Clean("clamav"),
                new ScanResult.SuspiciousContent("ai", "AI inspection unavailable: gateway HTTP 503"));

        PolicyDecision noRule = evaluator.evaluate(
                policyWith(rule("tag-pii", RuleCondition.PII_DETECTED, PolicyAction.TAG_AND_FORWARD)),
                results, MailDirection.INBOUND);
        assertThat(noRule.action()).isEqualTo(PolicyAction.ALLOW);
        assertThat(noRule.deferForScanFailure()).isTrue();
        assertThat(noRule.scanResults()).anyMatch(r -> r instanceof ScanResult.EngineFailed f
                && f.engineName().equals("ai") && f.reason().contains("failMode CLOSED"));

        // The tenant's own SUSPICIOUS_CONTENT rule decides, whatever it says.
        for (PolicyAction action : List.of(PolicyAction.QUARANTINE, PolicyAction.TAG_AND_FORWARD)) {
            PolicyDecision withRule = evaluator.evaluate(
                    policyWith(rule("ai-down", RuleCondition.SUSPICIOUS_CONTENT, action)),
                    results, MailDirection.INBOUND);
            assertThat(withRule.action()).isEqualTo(action);
            assertThat(withRule.deferForScanFailure()).isFalse();
        }

        // A rule for the other direction doesn't count.
        PolicyRule outboundOnly = new PolicyRule("ai-down-out", MailDirection.OUTBOUND, RuleCondition.SUSPICIOUS_CONTENT,
                null, null, PolicyAction.QUARANTINE, null, null, null, false, null, null);
        assertThat(evaluator.evaluate(policyWith(outboundOnly), results, MailDirection.INBOUND)
                .deferForScanFailure()).isTrue();

        // Another engine's SuspiciousContent is untouched: still allowed without a rule.
        PolicyDecision tika = evaluator.evaluate(policyWith(),
                List.of(new ScanResult.SuspiciousContent("tika", "Too many MIME parts")), MailDirection.INBOUND);
        assertThat(tika.deferForScanFailure()).isFalse();
    }

    @Test
    void aBlockingFindingWinsOverAnEngineFailure() {
        List<ScanResult> results = List.of(new ScanResult.MalwareFound("clamav", "EICAR"),
                new ScanResult.EngineFailed("presidio", "HTTP 500"));
        for (PolicyAction action : List.of(PolicyAction.REJECT, PolicyAction.QUARANTINE)) {
            PolicyDecision d = evaluator.evaluate(
                    policyWith(rule("malware", RuleCondition.MALWARE_FOUND, action)),
                    results, MailDirection.INBOUND);
            assertThat(d.action()).isEqualTo(action);
            assertThat(d.deferForScanFailure()).isFalse();
        }
    }

    @Test
    void firstMatchingRuleWins() {
        PolicyRule first = rule("quarantine-pii", RuleCondition.PII_DETECTED, PolicyAction.QUARANTINE);
        PolicyRule second = rule("tag-pii", RuleCondition.PII_DETECTED, PolicyAction.TAG_AND_FORWARD);
        CustomerPolicy policy = policyWith(first, second);
        PolicyDecision decision = evaluator.evaluate(policy,
                List.of(new ScanResult.PiiDetected("presidio", List.of("CREDIT_CARD"), 0.95)),
                MailDirection.INBOUND);
        assertThat(decision.action()).isEqualTo(PolicyAction.QUARANTINE);
        assertThat(decision.matchedRule().name()).isEqualTo("quarantine-pii");
    }

    @Test
    void entityFilterRequiresOverlap() {
        PolicyRule rule = new PolicyRule("cc-only", null, RuleCondition.PII_DETECTED,
                List.of("CREDIT_CARD"), null, PolicyAction.QUARANTINE,
                null, null, null, false, null, null);
        CustomerPolicy policy = policyWith(rule);

        // EMAIL_ADDRESS does not match CREDIT_CARD filter
        PolicyDecision none = evaluator.evaluate(policy,
                List.of(new ScanResult.PiiDetected("presidio", List.of("EMAIL_ADDRESS"), 0.9)),
                MailDirection.INBOUND);
        assertThat(none.action()).isEqualTo(PolicyAction.ALLOW);

        // CREDIT_CARD matches
        PolicyDecision yes = evaluator.evaluate(policy,
                List.of(new ScanResult.PiiDetected("presidio", List.of("CREDIT_CARD"), 0.9)),
                MailDirection.INBOUND);
        assertThat(yes.action()).isEqualTo(PolicyAction.QUARANTINE);
    }

    @Test
    void confidenceBelowFilterExcludesHighConfidenceMatches() {
        PolicyRule rule = new PolicyRule("low-conf-only", null, RuleCondition.PII_DETECTED,
                null, 0.7, PolicyAction.TAG_AND_FORWARD,
                null, null, "X-Maybe-PII: low-conf", false, null, null);
        CustomerPolicy policy = policyWith(rule);

        PolicyDecision high = evaluator.evaluate(policy,
                List.of(new ScanResult.PiiDetected("presidio", List.of("PERSON"), 0.95)),
                MailDirection.INBOUND);
        assertThat(high.action()).isEqualTo(PolicyAction.ALLOW);

        PolicyDecision low = evaluator.evaluate(policy,
                List.of(new ScanResult.PiiDetected("presidio", List.of("PERSON"), 0.4)),
                MailDirection.INBOUND);
        assertThat(low.action()).isEqualTo(PolicyAction.TAG_AND_FORWARD);
    }

    @Test
    void webhookAlertCollapsesToSecondaryAction() {
        PolicyRule rule = new PolicyRule("alert-and-quarantine", null,
                RuleCondition.MALWARE_FOUND, null, null,
                PolicyAction.WEBHOOK_ALERT, null, null, null,
                true, "https://hooks.example.com/alert", PolicyAction.QUARANTINE);
        CustomerPolicy policy = policyWith(rule);

        PolicyDecision decision = evaluator.evaluate(policy,
                List.of(new ScanResult.MalwareFound("clamav", "Trojan.Test")),
                MailDirection.INBOUND);
        assertThat(decision.action()).isEqualTo(PolicyAction.QUARANTINE);
        assertThat(decision.fireWebhook()).isTrue();
        assertThat(decision.webhookUrl()).isEqualTo("https://hooks.example.com/alert");
    }

    @Test
    void webhookAlertCheckboxFiresWebhookOnPrimaryAction() {
        PolicyRule rule = new PolicyRule("reject-with-alert", null,
                RuleCondition.MALWARE_FOUND, null, null,
                PolicyAction.REJECT, 550, "Blocked", null,
                true, "https://hooks.example.com/x", null);
        CustomerPolicy policy = policyWith(rule);

        PolicyDecision decision = evaluator.evaluate(policy,
                List.of(new ScanResult.MalwareFound("clamav", "x")),
                MailDirection.INBOUND);
        assertThat(decision.action()).isEqualTo(PolicyAction.REJECT);
        assertThat(decision.fireWebhook()).isTrue();
    }

    @Test
    void inboundRuleSkippedForOutboundMail() {
        PolicyRule rule = new PolicyRule("inbound-only", MailDirection.INBOUND,
                RuleCondition.MALWARE_FOUND, null, null, PolicyAction.REJECT,
                550, "Blocked", null, false, null, null);
        CustomerPolicy policy = policyWith(rule);
        PolicyDecision decision = evaluator.evaluate(policy,
                List.of(new ScanResult.MalwareFound("clamav", "Eicar")),
                MailDirection.OUTBOUND);
        assertThat(decision.action()).isEqualTo(PolicyAction.ALLOW);
        assertThat(decision.matchedRule()).isNull();
    }

    @Test
    void outboundRuleMatchesOutboundMail() {
        PolicyRule rule = new PolicyRule("outbound-dlp", MailDirection.OUTBOUND,
                RuleCondition.PII_DETECTED, null, null, PolicyAction.QUARANTINE,
                null, null, null, false, null, null);
        CustomerPolicy policy = policyWith(rule);
        PolicyDecision decision = evaluator.evaluate(policy,
                List.of(new ScanResult.PiiDetected("presidio", List.of("CREDIT_CARD"), 0.9)),
                MailDirection.OUTBOUND);
        assertThat(decision.action()).isEqualTo(PolicyAction.QUARANTINE);
        assertThat(decision.matchedRule().name()).isEqualTo("outbound-dlp");
    }

    @Test
    void anyRuleMatchesBothDirections() {
        PolicyRule rule = rule("any-malware", RuleCondition.MALWARE_FOUND, PolicyAction.REJECT);
        CustomerPolicy policy = policyWith(rule);

        PolicyDecision inbound = evaluator.evaluate(policy,
                List.of(new ScanResult.MalwareFound("clamav", "x")),
                MailDirection.INBOUND);
        assertThat(inbound.action()).isEqualTo(PolicyAction.REJECT);

        PolicyDecision outbound = evaluator.evaluate(policy,
                List.of(new ScanResult.MalwareFound("clamav", "x")),
                MailDirection.OUTBOUND);
        assertThat(outbound.action()).isEqualTo(PolicyAction.REJECT);
    }

    @Test
    void directionFilteringPreservesFirstMatchWins() {
        PolicyRule outboundOnly = new PolicyRule("outbound-quarantine", MailDirection.OUTBOUND,
                RuleCondition.MALWARE_FOUND, null, null, PolicyAction.QUARANTINE,
                null, null, null, false, null, null);
        PolicyRule anyReject = new PolicyRule("any-reject", null,
                RuleCondition.MALWARE_FOUND, null, null, PolicyAction.REJECT,
                550, "Blocked", null, false, null, null);
        CustomerPolicy policy = policyWith(outboundOnly, anyReject);

        // Inbound: first rule skipped (OUTBOUND only), second rule matches
        PolicyDecision inbound = evaluator.evaluate(policy,
                List.of(new ScanResult.MalwareFound("clamav", "x")),
                MailDirection.INBOUND);
        assertThat(inbound.action()).isEqualTo(PolicyAction.REJECT);
        assertThat(inbound.matchedRule().name()).isEqualTo("any-reject");

        // Outbound: first rule matches (OUTBOUND), second never reached
        PolicyDecision outbound = evaluator.evaluate(policy,
                List.of(new ScanResult.MalwareFound("clamav", "x")),
                MailDirection.OUTBOUND);
        assertThat(outbound.action()).isEqualTo(PolicyAction.QUARANTINE);
        assertThat(outbound.matchedRule().name()).isEqualTo("outbound-quarantine");
    }

    @Test
    void webhookUrlFallsBackToCustomerLevelAndCarriesTheSecret() {
        CustomerPolicy.WebhookConfig hook =
                new CustomerPolicy.WebhookConfig("https://hooks.example/customer", "secret-1");
        PolicyRule usesDefault = new PolicyRule("alert", null, RuleCondition.MALWARE_FOUND,
                null, null, PolicyAction.REJECT, 550, "no", null, true, null, null);
        PolicyRule overrides = new PolicyRule("alert-own", null, RuleCondition.MALWARE_FOUND,
                null, null, PolicyAction.REJECT, 550, "no", null, true,
                "https://hooks.example/rule", null);
        List<ScanResult> malware = List.of(new ScanResult.MalwareFound("clamav", "x"));

        PolicyDecision d1 = evaluator.evaluate(withWebhook(hook, usesDefault), malware, MailDirection.INBOUND);
        assertThat(d1.fireWebhook()).isTrue();
        assertThat(d1.webhookUrl()).isEqualTo("https://hooks.example/customer");
        assertThat(d1.webhookSecret()).isEqualTo("secret-1");
        assertThat(d1.toString()).doesNotContain("secret-1");

        PolicyDecision d2 = evaluator.evaluate(withWebhook(hook, overrides), malware, MailDirection.INBOUND);
        assertThat(d2.webhookUrl()).isEqualTo("https://hooks.example/rule");
        assertThat(d2.webhookSecret()).isEqualTo("secret-1");

        PolicyDecision d3 = evaluator.evaluate(withWebhook(null, usesDefault), malware, MailDirection.INBOUND);
        assertThat(d3.webhookUrl()).isNull();
        assertThat(d3.webhookSecret()).isNull();
    }

    @Test
    void decisionCarriesQuarantineSettings() {
        CustomerPolicy policy = policyWith(
                rule("hold", RuleCondition.MALWARE_FOUND, PolicyAction.QUARANTINE));
        PolicyDecision decision = evaluator.evaluate(policy,
                List.of(new ScanResult.MalwareFound("clamav", "x")), MailDirection.INBOUND);
        assertThat(decision.quarantine()).isEqualTo(policy.quarantine());
    }

    @Test
    void tlsNotPqcMatchesClassicalAndPlainButNotPqcOrUnknown() {
        CustomerPolicy policy = policyWith(
                rule("tag-classical", RuleCondition.TLS_NOT_PQC, PolicyAction.TAG_AND_FORWARD));
        List<ScanResult> clean = List.of(new ScanResult.Clean("clamav"));
        assertThat(evaluator.evaluate(policy, clean, MailDirection.INBOUND, TlsInfo.KexClass.CLASSICAL)
                .matchedRule().name()).isEqualTo("tag-classical");
        assertThat(evaluator.evaluate(policy, clean, MailDirection.INBOUND, TlsInfo.KexClass.NONE)
                .action()).isEqualTo(PolicyAction.TAG_AND_FORWARD);
        assertThat(evaluator.evaluate(policy, clean, MailDirection.INBOUND, TlsInfo.KexClass.PQC)
                .action()).isEqualTo(PolicyAction.ALLOW);
        assertThat(evaluator.evaluate(policy, clean, MailDirection.INBOUND).action())
                .isEqualTo(PolicyAction.ALLOW);
    }

    @Test
    void contentRulesWinOverAnEarlierTlsRule() {
        CustomerPolicy policy = policyWith(
                rule("tag-classical", RuleCondition.TLS_NOT_PQC, PolicyAction.TAG_AND_FORWARD),
                rule("block-malware", RuleCondition.MALWARE_FOUND, PolicyAction.REJECT));
        PolicyDecision d = evaluator.evaluate(policy,
                List.of(new ScanResult.MalwareFound("clamav", "Eicar")),
                MailDirection.INBOUND, TlsInfo.KexClass.CLASSICAL);
        assertThat(d.action()).isEqualTo(PolicyAction.REJECT);
        assertThat(d.matchedRule().name()).isEqualTo("block-malware");
    }

    @Test
    void stricterTlsRuleWinsOverALenientContentRule() {
        CustomerPolicy policy = policyWith(
                rule("tag-pii", RuleCondition.PII_DETECTED, PolicyAction.TAG_AND_FORWARD),
                rule("hold-classical", RuleCondition.TLS_NOT_PQC, PolicyAction.QUARANTINE));
        List<ScanResult> pii = List.of(new ScanResult.PiiDetected("presidio", List.of("US_SSN"), 0.9));
        PolicyDecision d = evaluator.evaluate(policy, pii, MailDirection.INBOUND, TlsInfo.KexClass.CLASSICAL);
        assertThat(d.action()).isEqualTo(PolicyAction.QUARANTINE);
        assertThat(d.matchedRule().name()).isEqualTo("hold-classical");
        // Over post-quantum TLS only the content rule applies.
        assertThat(evaluator.evaluate(policy, pii, MailDirection.INBOUND, TlsInfo.KexClass.PQC)
                .matchedRule().name()).isEqualTo("tag-pii");
    }

    @Test
    void contentRuleWinsATie() {
        CustomerPolicy policy = policyWith(
                rule("hold-classical", RuleCondition.TLS_NOT_PQC, PolicyAction.QUARANTINE),
                rule("hold-malware", RuleCondition.MALWARE_FOUND, PolicyAction.QUARANTINE));
        PolicyDecision d = evaluator.evaluate(policy,
                List.of(new ScanResult.MalwareFound("clamav", "Eicar")),
                MailDirection.INBOUND, TlsInfo.KexClass.NONE);
        assertThat(d.matchedRule().name()).isEqualTo("hold-malware");
    }

    @Test
    void losingRulesWebhookAlertStillFires() {
        PolicyRule alertingMalware = new PolicyRule("hold-malware", null, RuleCondition.MALWARE_FOUND, null, null,
                PolicyAction.QUARANTINE, null, null, null, true, "https://soc.test/hook", null);
        CustomerPolicy policy = policyWith(
                alertingMalware,
                rule("reject-classical", RuleCondition.TLS_NOT_PQC, PolicyAction.REJECT));
        PolicyDecision d = evaluator.evaluate(policy,
                List.of(new ScanResult.MalwareFound("clamav", "Eicar")),
                MailDirection.INBOUND, TlsInfo.KexClass.CLASSICAL);
        assertThat(d.action()).isEqualTo(PolicyAction.REJECT);
        assertThat(d.fireWebhook()).isTrue();
        assertThat(d.webhookUrl()).isEqualTo("https://soc.test/hook");
    }

    // ----- AI_FINDING (Phase 10g) -----

    private static ScanResult.AiFinding aiFinding(com.smtpproxy.common.ai.AiCategory category, double confidence) {
        return new ScanResult.AiFinding("ai", List.of(new ScanResult.AiFinding.Finding(
                category, confidence, com.smtpproxy.common.ai.AiSeverity.HIGH, "Gift card request; claims to be the CEO")));
    }

    private static PolicyRule aiRule(String name, MailDirection direction, PolicyAction action, double min,
                                     com.smtpproxy.common.ai.AiCategory... categories) {
        return new PolicyRule(name, direction, RuleCondition.AI_FINDING, null, null, action, null, null,
                action == PolicyAction.TAG_AND_FORWARD ? "X-SmtpProxy-AI-Warning: possible BEC" : null,
                action == PolicyAction.QUARANTINE, null, null, List.of(categories), min);
    }

    @Test
    void becConfidenceTiersPickQuarantineOrTag() {
        var bec = new com.smtpproxy.common.ai.AiCategory[]{
                com.smtpproxy.common.ai.AiCategory.BEC_PAYMENT_FRAUD,
                com.smtpproxy.common.ai.AiCategory.BEC_IMPERSONATION};
        CustomerPolicy policy = policyWith(
                aiRule("bec-high", MailDirection.INBOUND, PolicyAction.QUARANTINE, 0.8, bec),
                aiRule("bec-medium", MailDirection.INBOUND, PolicyAction.TAG_AND_FORWARD, 0.5, bec));

        PolicyDecision high = evaluator.evaluate(policy, List.of(new ScanResult.Clean("clamav"),
                aiFinding(com.smtpproxy.common.ai.AiCategory.BEC_IMPERSONATION, 0.93)), MailDirection.INBOUND);
        assertThat(high.action()).isEqualTo(PolicyAction.QUARANTINE);
        assertThat(high.fireWebhook()).isTrue();

        PolicyDecision medium = evaluator.evaluate(policy,
                List.of(aiFinding(com.smtpproxy.common.ai.AiCategory.BEC_PAYMENT_FRAUD, 0.6)), MailDirection.INBOUND);
        assertThat(medium.action()).isEqualTo(PolicyAction.TAG_AND_FORWARD);
        assertThat(medium.matchedRule().name()).isEqualTo("bec-medium");

        PolicyDecision otherCategory = evaluator.evaluate(policy,
                List.of(aiFinding(com.smtpproxy.common.ai.AiCategory.PHISHING, 0.99)), MailDirection.INBOUND);
        assertThat(otherCategory.action()).isEqualTo(PolicyAction.ALLOW);
    }

    @Test
    void aiRuleWithoutCategoriesMatchesAnyFindingButNotOtherResults() {
        CustomerPolicy policy = policyWith(aiRule("any-ai", MailDirection.ANY, PolicyAction.QUARANTINE, 0.0));
        assertThat(evaluator.evaluate(policy,
                List.of(aiFinding(com.smtpproxy.common.ai.AiCategory.BEC_ACCOUNT_TAKEOVER, 0.7)),
                MailDirection.OUTBOUND).action()).isEqualTo(PolicyAction.QUARANTINE);
        assertThat(evaluator.evaluate(policy,
                List.of(new ScanResult.SuspiciousContent("ai", "gateway down")),
                MailDirection.OUTBOUND).action()).isEqualTo(PolicyAction.ALLOW);
    }

    @Test
    void unscannedMatchesNothingAndDoesNotDefer() {
        CustomerPolicy policy = policyWith(
                rule("suspicious", RuleCondition.SUSPICIOUS_CONTENT, PolicyAction.QUARANTINE),
                aiRule("any-ai", MailDirection.ANY, PolicyAction.QUARANTINE, 0.0));
        PolicyDecision d = evaluator.evaluate(policy,
                List.of(new ScanResult.Clean("clamav"), new ScanResult.Unscanned("ai", "TIMEOUT")),
                MailDirection.INBOUND);
        assertThat(d.action()).isEqualTo(PolicyAction.ALLOW);
        assertThat(d.deferForScanFailure()).isFalse();
    }

    private static CustomerPolicy withWebhook(CustomerPolicy.WebhookConfig hook, PolicyRule... rules) {
        CustomerPolicy base = policyWith(rules);
        return new CustomerPolicy(base.customerId(), base.version(), base.updatedAt(), base.scanning(),
                base.rules(), base.relay(), base.outboundRelay(), base.quarantine(), hook, null, null);
    }

    private static PolicyRule rule(String name, RuleCondition condition, PolicyAction action) {
        return new PolicyRule(name, null, condition, null, null, action,
                action == PolicyAction.REJECT ? 550 : null,
                action == PolicyAction.REJECT ? "Blocked" : null,
                action == PolicyAction.TAG_AND_FORWARD ? "X-Scan: dirty" : null,
                false, null, null);
    }

    private static CustomerPolicy policyWith(PolicyRule... rules) {
        return new CustomerPolicy(
                "cust-1", 1, Instant.now(),
                new CustomerPolicy.ScanningConfig(
                        new CustomerPolicy.EngineConfig(true, Duration.ofSeconds(5)),
                        new CustomerPolicy.PresidioConfig(true, List.of(), 0.5, Duration.ofSeconds(5)),
                        new CustomerPolicy.EngineConfig(false, Duration.ofSeconds(5)),
                        new CustomerPolicy.TikaConfig(true, 10_000_000L, List.of())),
                List.of(rules),
                new CustomerPolicy.RelayConfig("upstream", 25, false, false),
                null,
                new CustomerPolicy.QuarantineConfig(30, "admin@example.com"),
                null, null, null
        );
    }
}
