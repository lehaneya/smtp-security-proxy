package com.smtpproxy.policy;

import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.model.PolicyAction;
import com.smtpproxy.common.model.PolicyRule;
import com.smtpproxy.common.model.PolicyRule.RuleCondition;
import com.smtpproxy.common.model.ScanResult;
import com.smtpproxy.common.tls.TlsInfo;

import java.util.List;

/**
 * Evaluates scan results against a {@link CustomerPolicy}'s rule list, returning the
 * action to take. Content rules are evaluated in declaration order; the first match wins.
 * Transport rules ({@code TLS_NOT_PQC}) are evaluated on their own, and the stricter of the
 * two decisions is taken (see {@link #evaluate(CustomerPolicy, List, MailDirection, TlsInfo.KexClass)}).
 *
 * <p>If no rule matches, the default action is {@link PolicyAction#ALLOW}.
 */
public class PolicyEvaluator {

    public PolicyDecision evaluate(CustomerPolicy policy, List<ScanResult> scanResults,
                                   MailDirection direction) {
        return evaluate(policy, scanResults, direction, null);
    }

    /**
     * Takes the first matching content rule and the first matching transport rule
     * ({@code TLS_NOT_PQC}), each in list order, and returns the stricter decision:
     * REJECT, then QUARANTINE, then TAG_AND_FORWARD, then ALLOW. On a tie the content rule wins.
     * Neither kind can hide the other: a rule for classical TLS can't let malware through, and
     * a lenient content rule (say, tagging PII) can't let classical mail past a stricter
     * transport rule. If the losing rule asked for a webhook alert and the winner didn't, the
     * alert still fires (to the losing rule's endpoint).
     *
     * @param receivedKex how the message's arrival was protected; {@code null} when unknown,
     *                    in which case {@code TLS_NOT_PQC} rules never match
     */
    public PolicyDecision evaluate(CustomerPolicy policy, List<ScanResult> scanResults,
                                   MailDirection direction, TlsInfo.KexClass receivedKex) {
        PolicyDecision content = null;
        for (PolicyRule rule : policy.rules()) {
            if (!rule.direction().matches(direction)) continue;
            if (findMatching(rule, scanResults) != null) {
                content = decide(policy, rule, scanResults);
                break;
            }
        }
        PolicyDecision transport = null;
        if (receivedKex != null && receivedKex != TlsInfo.KexClass.PQC) {
            for (PolicyRule rule : policy.rules()) {
                if (rule.condition() == RuleCondition.TLS_NOT_PQC && rule.direction().matches(direction)) {
                    transport = decide(policy, rule, scanResults);
                    break;
                }
            }
        }
        if (content == null && transport == null) return PolicyDecision.allow(scanResults);
        if (transport == null) return content;
        if (content == null) return transport;
        boolean transportWins = severity(transport.action()) > severity(content.action());
        return withAlertOf(transportWins ? transport : content, transportWins ? content : transport);
    }

    /** How strongly an action holds mail back; higher is stricter. */
    private static int severity(PolicyAction action) {
        return switch (action) {
            case REJECT -> 3;
            case QUARANTINE -> 2;
            case TAG_AND_FORWARD -> 1;
            case ALLOW, WEBHOOK_ALERT -> 0;     // WEBHOOK_ALERT is resolved in decide()
        };
    }

    /** {@code winner}, also firing {@code loser}'s webhook alert when the winner has none. */
    private static PolicyDecision withAlertOf(PolicyDecision winner, PolicyDecision loser) {
        if (winner.fireWebhook() || !loser.fireWebhook()) return winner;
        return new PolicyDecision(winner.action(), winner.matchedRule(), winner.scanResults(), true,
                loser.webhookUrl(), loser.webhookSecret(), winner.quarantine());
    }

    private static PolicyDecision decide(CustomerPolicy policy, PolicyRule rule, List<ScanResult> scanResults) {
        PolicyAction action = rule.action();
        CustomerPolicy.WebhookConfig webhook = policy.webhook();
        String webhookUrl = rule.webhookUrl() != null && !rule.webhookUrl().isBlank()
                ? rule.webhookUrl()
                : webhook != null ? webhook.url() : null;
        String webhookSecret = webhook != null ? webhook.secret() : null;
        boolean fireWebhook = rule.webhookAlert() || action == PolicyAction.WEBHOOK_ALERT;

        // WEBHOOK_ALERT is meta — replace it with the rule's secondary action for
        // the actual delivery decision.
        if (action == PolicyAction.WEBHOOK_ALERT) {
            action = rule.secondaryAction() != null
                    ? rule.secondaryAction()
                    : PolicyAction.ALLOW;
        }

        return new PolicyDecision(action, rule, scanResults, fireWebhook, webhookUrl,
                webhookSecret, policy.quarantine());
    }

    private static ScanResult findMatching(PolicyRule rule, List<ScanResult> results) {
        for (ScanResult r : results) {
            if (matches(rule, r)) return r;
        }
        return null;
    }

    private static boolean matches(PolicyRule rule, ScanResult result) {
        return switch (result) {
            case ScanResult.Clean ignored -> false;

            case ScanResult.MalwareFound mf ->
                    rule.condition() == RuleCondition.MALWARE_FOUND;

            case ScanResult.PiiDetected pii -> {
                if (rule.condition() != RuleCondition.PII_DETECTED) yield false;
                if (rule.entities() != null && !rule.entities().isEmpty()) {
                    boolean overlap = pii.entityTypes().stream().anyMatch(rule.entities()::contains);
                    if (!overlap) yield false;
                }
                if (rule.confidenceBelow() != null
                        && pii.maxConfidence() >= rule.confidenceBelow()) {
                    yield false;
                }
                yield true;
            }

            case ScanResult.BlockedMimeType bm ->
                    rule.condition() == RuleCondition.BLOCKED_MIME_TYPE;

            case ScanResult.SuspiciousContent sc ->
                    rule.condition() == RuleCondition.SUSPICIOUS_CONTENT;

            // An unscanned message is never a rule's business: see PolicyDecision#deferForScanFailure.
            case ScanResult.EngineFailed ef -> false;
        };
    }
}
