package com.smtpproxy.common.model;

public enum PolicyAction {
    /** Return a 5xx SMTP error. The sending MTA generates a bounce. */
    REJECT,

    /** Accept the message but hold it for admin review instead of relaying. */
    QUARANTINE,

    /** Add violation headers/subject tag and relay to upstream MTA. */
    TAG_AND_FORWARD,

    /** Fire a webhook to the customer's security endpoint, then apply secondary action. */
    WEBHOOK_ALERT,

    /** No violation — relay to upstream MTA unchanged. */
    ALLOW
}
