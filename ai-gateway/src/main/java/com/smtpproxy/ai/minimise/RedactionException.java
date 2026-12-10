package com.smtpproxy.ai.minimise;

/**
 * The analyzer couldn't be asked or gave no usable answer. The call fails (503
 * {@code REDACTION_UNAVAILABLE}) rather than send unredacted text. The message never carries
 * mail text.
 */
public class RedactionException extends RuntimeException {
    public RedactionException(String message, Throwable cause) {
        super(message, cause);
    }
}
