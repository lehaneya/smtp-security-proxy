package com.smtpproxy.policy;

import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.PolicyAction;
import com.smtpproxy.common.model.PolicyRule;
import com.smtpproxy.common.model.ScanResult;

import java.util.List;

/**
 * Resolved decision produced by {@link PolicyEvaluator}: which action to take, the rule
 * that triggered it, and whether to fire a webhook in addition. {@code matchedRule} is
 * {@code null} when no rule matched (default ALLOW).
 *
 * <p>The decision also carries the policy settings needed to carry it out, so the
 * dispatcher never reads the policy itself:
 * <ul>
 *   <li>{@code webhookUrl}: the rule's {@code webhookUrl}, else the policy's
 *       {@code webhook.url}</li>
 *   <li>{@code webhookSecret}: the policy's {@code webhook.secret}, or {@code null} for an
 *       unsigned webhook</li>
 *   <li>{@code quarantine}: the policy's {@code quarantine} block (retention, admin
 *       notification), or {@code null}</li>
 *   <li>{@code domains}: the tenant's domains, so a sender notice only goes to the tenant's own
 *       addresses; {@code null} when not known</li>
 * </ul>
 */
public record PolicyDecision(
        PolicyAction action,
        PolicyRule matchedRule,
        List<ScanResult> scanResults,
        boolean fireWebhook,
        String webhookUrl,
        String webhookSecret,
        CustomerPolicy.QuarantineConfig quarantine,
        CustomerPolicy.DomainsConfig domains
) {
    public PolicyDecision {
        scanResults = List.copyOf(scanResults);
    }

    public PolicyDecision(PolicyAction action, PolicyRule matchedRule, List<ScanResult> scanResults,
                          boolean fireWebhook, String webhookUrl) {
        this(action, matchedRule, scanResults, fireWebhook, webhookUrl, null, null, null);
    }

    public PolicyDecision(PolicyAction action, PolicyRule matchedRule, List<ScanResult> scanResults,
                          boolean fireWebhook, String webhookUrl, String webhookSecret,
                          CustomerPolicy.QuarantineConfig quarantine) {
        this(action, matchedRule, scanResults, fireWebhook, webhookUrl, webhookSecret, quarantine, null);
    }

    public static PolicyDecision allow(List<ScanResult> results) {
        return new PolicyDecision(PolicyAction.ALLOW, null, results, false, null);
    }

    /**
     * True when an engine failed to scan the message ({@link ScanResult.EngineFailed}) and the
     * decision doesn't already hold the message back. The caller then answers 451 so the sender
     * retries later, instead of relaying or tagging mail that wasn't fully scanned (fail closed).
     * A REJECT or QUARANTINE from another engine's finding still applies as decided.
     */
    public boolean deferForScanFailure() {
        return action != PolicyAction.REJECT && action != PolicyAction.QUARANTINE
                && scanResults.stream().anyMatch(r -> r instanceof ScanResult.EngineFailed);
    }

    /** Keeps the webhook secret out of logs. */
    @Override
    public String toString() {
        return "PolicyDecision[action=" + action
                + ", matchedRule=" + (matchedRule != null ? matchedRule.name() : null)
                + ", scanResults=" + scanResults
                + ", fireWebhook=" + fireWebhook
                + ", webhookUrl=" + webhookUrl
                + ", webhookSecret=" + (webhookSecret != null ? "<set>" : "<none>")
                + ", quarantine=" + quarantine + ", domains=" + domains + "]";
    }
}
