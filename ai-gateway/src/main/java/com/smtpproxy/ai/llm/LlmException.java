package com.smtpproxy.ai.llm;

import java.time.Duration;

/**
 * A provider call that produced no usable verdict. The proxy treats every kind the same way, by
 * applying the tenant's failure mode; the kind is for logs, metrics and the {@code Retry-After}.
 */
public class LlmException extends RuntimeException {

    public enum Kind {
        /** The provider didn't answer within the request's timeout. */
        TIMEOUT,
        /** HTTP 429 from the provider. */
        RATE_LIMITED,
        /** Any other non-2xx, or a connection failure. */
        PROVIDER_ERROR,
        /** The reply wasn't JSON, didn't match the verdict schema, or was cut off. */
        INVALID_OUTPUT,
        /** The provider declined to answer (safety refusal, blocked prompt). */
        REFUSED,
        /** No key or endpoint for the selected provider, or the provider rejected our key. */
        UNCONFIGURED
    }

    private final Kind kind;
    private final Duration retryAfter;

    public LlmException(Kind kind, String message) {
        this(kind, message, null, null);
    }

    public LlmException(Kind kind, String message, Duration retryAfter, Throwable cause) {
        super(message, cause);
        this.kind = kind;
        this.retryAfter = retryAfter;
    }

    public Kind kind() { return kind; }

    /** From the provider's {@code Retry-After}, when it sent one. */
    public Duration retryAfter() { return retryAfter; }
}
