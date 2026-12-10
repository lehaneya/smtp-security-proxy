package com.smtpproxy.common.model;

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
        PolicyAction secondaryAction     // action to take after WEBHOOK_ALERT
) {
    public PolicyRule {
        if (direction == null) direction = MailDirection.ANY;
        if (entities != null) {
            entities = List.copyOf(entities);
        }
    }

    public enum RuleCondition {
        MALWARE_FOUND,
        PII_DETECTED,
        SUSPICIOUS_CONTENT,
        BLOCKED_MIME_TYPE,
        /**
         * The message arrived over plain text or over TLS with a classical key exchange
         * (Phase 12d). Checked only when no content rule matched, so a tagging rule for
         * classical TLS never hides malware.
         */
        TLS_NOT_PQC
    }
}
