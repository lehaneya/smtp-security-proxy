package com.smtpproxy.policy;

import com.smtpproxy.common.model.PolicyAction;

/**
 * Result of an {@link ActionDispatcher#dispatch} call. Carries the SMTP response code
 * and message that the session handler should write back to the upstream client.
 */
public record ActionOutcome(PolicyAction action, int smtpCode, String smtpMessage, String quarantineId) {

    public static ActionOutcome accepted(PolicyAction action) {
        return new ActionOutcome(action, 250, "OK: Message accepted for delivery", null);
    }

    public static ActionOutcome quarantined(String id) {
        return new ActionOutcome(PolicyAction.QUARANTINE, 250,
                "OK: Message accepted (held for review)", id);
    }

    public static ActionOutcome rejected(int code, String message) {
        return new ActionOutcome(PolicyAction.REJECT, code, message, null);
    }

    public static ActionOutcome temporaryFailure() {
        return new ActionOutcome(PolicyAction.REJECT, 451,
                "Local error processing message — try again later", null);
    }
}
