package com.smtpproxy.common.model;

import com.smtpproxy.common.ai.AiCategory;

import java.util.List;

/**
 * A single rule within a CustomerPolicy. Rules are evaluated in declaration order;
 * the first match wins.
 */
public record PolicyRule(
        String name,
        MailDirection direction,          // INBOUND, OUTBOUND, or ANY — null defaults to ANY
        RuleCondition condition,
        List<String> entities,           // for PII_DETECTED conditions: which entity types trigger this rule
        Double confidenceBelow,          // optional: only trigger if confidence < threshold
        PolicyAction action,
        Integer rejectCode,              // for REJECT action (e.g. 550)
        String rejectMessage,            // for REJECT action
        String headerTag,                // for TAG_AND_FORWARD action (e.g. "X-Virus: found")
        boolean webhookAlert,            // send webhook in addition to primary action
        String webhookUrl,               // overrides customer-level webhook URL if set
        PolicyAction secondaryAction,    // action to take after WEBHOOK_ALERT
        List<AiCategory> categories,     // for AI_FINDING: which categories trigger this rule; empty = any
        Double minConfidence,            // for AI_FINDING: only trigger at or above this confidence
        SenderNotice notifySender,       // outbound QUARANTINE / REJECT: what the sender is told; null = NONE
        String senderReason              // with notifySender REASON: the explanation, instead of the built-in one
) {
    /** Longest {@code senderReason}: it goes into a 550 reply line. */
    public static final int MAX_SENDER_REASON_CHARS = 200;

    /**
     * What the sender of a held or rejected outbound message is told (Phase 10d). Inbound senders
     * are never told anything, so an attacker learns nothing about the filter.
     */
    public enum SenderNotice {
        /** Nothing (a REJECT still answers with the rule's {@code rejectMessage}). */
        NONE,
        /** Quarantine: "held for review by your security team", with no reason. */
        GENERIC,
        /** Quarantine notice or 550 reply that says why, so the sender can fix and resend. */
        REASON
    }

    public PolicyRule {
        if (direction == null) direction = MailDirection.ANY;
        if (entities != null) {
            entities = List.copyOf(entities);
        }
        categories = CustomerPolicy.copyOrEmpty(categories);
        if (condition != RuleCondition.AI_FINDING && (!categories.isEmpty() || minConfidence != null)) {
            throw new IllegalArgumentException("rule " + name
                    + ": categories and minConfidence apply only to AI_FINDING rules");
        }
        if (minConfidence != null && (minConfidence < 0 || minConfidence > 1)) {
            throw new IllegalArgumentException("rule " + name + ": minConfidence must be 0..1");
        }
        for (AiCategory c : categories) {
            if (!direction.matches(c.direction())) {
                throw new IllegalArgumentException("rule " + name + ": category " + c
                        + " is " + c.direction() + " only, the rule is " + direction);
            }
        }
        if (notifySender == null) notifySender = SenderNotice.NONE;
        if (notifySender != SenderNotice.NONE) {
            if (direction == MailDirection.INBOUND) {
                throw new IllegalArgumentException("rule " + name
                        + ": notifySender must be NONE on INBOUND rules; inbound senders are never told");
            }
            PolicyAction effective = action == PolicyAction.WEBHOOK_ALERT ? secondaryAction : action;
            if (effective != PolicyAction.QUARANTINE && effective != PolicyAction.REJECT) {
                throw new IllegalArgumentException("rule " + name
                        + ": notifySender applies only to QUARANTINE and REJECT rules");
            }
            if (categories.contains(AiCategory.BEC_ACCOUNT_TAKEOVER)) {
                throw new IllegalArgumentException("rule " + name
                        + ": notifySender must be NONE for BEC_ACCOUNT_TAKEOVER; the sender may be the attacker");
            }
        }
        if (senderReason != null) {
            senderReason = senderReason.strip();
            if (senderReason.isEmpty()) senderReason = null;
        }
        if (senderReason != null) {
            if (notifySender != SenderNotice.REASON) {
                throw new IllegalArgumentException("rule " + name + ": senderReason needs notifySender: REASON");
            }
            if (senderReason.length() > MAX_SENDER_REASON_CHARS) {
                throw new IllegalArgumentException("rule " + name + ": senderReason is over "
                        + MAX_SENDER_REASON_CHARS + " characters");
            }
            if (senderReason.chars().anyMatch(ch -> ch < 0x20 || ch == 0x7f)) {
                throw new IllegalArgumentException("rule " + name + ": senderReason must be one line");
            }
        }
    }

    /** A rule without AI fields. */
    public PolicyRule(String name, MailDirection direction, RuleCondition condition, List<String> entities,
                      Double confidenceBelow, PolicyAction action, Integer rejectCode, String rejectMessage,
                      String headerTag, boolean webhookAlert, String webhookUrl, PolicyAction secondaryAction) {
        this(name, direction, condition, entities, confidenceBelow, action, rejectCode, rejectMessage,
                headerTag, webhookAlert, webhookUrl, secondaryAction, null, null, null, null);
    }

    /** A rule without sender notices. */
    public PolicyRule(String name, MailDirection direction, RuleCondition condition, List<String> entities,
                      Double confidenceBelow, PolicyAction action, Integer rejectCode, String rejectMessage,
                      String headerTag, boolean webhookAlert, String webhookUrl, PolicyAction secondaryAction,
                      List<AiCategory> categories, Double minConfidence) {
        this(name, direction, condition, entities, confidenceBelow, action, rejectCode, rejectMessage,
                headerTag, webhookAlert, webhookUrl, secondaryAction, categories, minConfidence, null, null);
    }

    /** Whether an AI finding is strong enough and of a category this rule names. */
    public boolean acceptsAiFinding(AiCategory category, double confidence) {
        return (categories.isEmpty() || categories.contains(category))
                && (minConfidence == null || confidence >= minConfidence);
    }

    public enum RuleCondition {
        MALWARE_FOUND,
        PII_DETECTED,
        SUSPICIOUS_CONTENT,
        BLOCKED_MIME_TYPE,
        /**
         * The AI inspection (Phase 10) reported a finding in one of the rule's {@code categories}
         * (any category when empty) with confidence at or above {@code minConfidence}.
         */
        AI_FINDING,
        /**
         * The message arrived over plain text or over TLS with a classical key exchange
         * (Phase 12d). Checked only when no content rule matched, so a tagging rule for
         * classical TLS never hides malware.
         */
        TLS_NOT_PQC
    }
}
