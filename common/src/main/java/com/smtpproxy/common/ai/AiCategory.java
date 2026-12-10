package com.smtpproxy.common.ai;

import com.smtpproxy.common.model.MailDirection;

/**
 * What an AI content check can report (Phase 10). Each category belongs to one direction:
 * a request to the ai-gateway may only enable the categories of its own direction.
 */
public enum AiCategory {
    // Outbound: leaks, brand and claims (10c), account takeover (10g)
    SOURCE_CODE_LEAK(MailDirection.OUTBOUND),
    FINANCIAL_DATA_LEAK(MailDirection.OUTBOUND),
    PROPRIETARY_LEAK(MailDirection.OUTBOUND),
    TONE(MailDirection.OUTBOUND),
    OFF_BRAND(MailDirection.OUTBOUND),
    UNAPPROVED_PRICING(MailDirection.OUTBOUND),
    UNSUPPORTED_CLAIM(MailDirection.OUTBOUND),
    BEC_ACCOUNT_TAKEOVER(MailDirection.OUTBOUND),

    // Inbound: business email compromise (10g), phishing and social engineering (10c)
    BEC_PAYMENT_FRAUD(MailDirection.INBOUND),
    BEC_IMPERSONATION(MailDirection.INBOUND),
    BEC_DATA_REQUEST(MailDirection.INBOUND),
    PHISHING(MailDirection.INBOUND),
    SOCIAL_ENGINEERING(MailDirection.INBOUND);

    private final MailDirection direction;

    AiCategory(MailDirection direction) {
        this.direction = direction;
    }

    public MailDirection direction() {
        return direction;
    }
}
