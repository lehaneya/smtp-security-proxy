package com.smtpproxy.common.model;

/**
 * Direction of mail flow through the proxy.
 *
 * <ul>
 *   <li>{@link #INBOUND} — mail received on the SMTP port (25), destined for the customer's MTA</li>
 *   <li>{@link #OUTBOUND} — mail submitted on the submission port (587), destined for external delivery</li>
 *   <li>{@link #ANY} — used in policy rules to match both directions</li>
 * </ul>
 */
public enum MailDirection {
    INBOUND,
    OUTBOUND,
    ANY;

    /**
     * Returns true if this direction matches the other direction.
     * {@code ANY} matches everything.
     */
    public boolean matches(MailDirection other) {
        return this == ANY || other == ANY || this == other;
    }
}
