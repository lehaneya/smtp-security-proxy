package com.smtpproxy.common.exception;

/**
 * Thrown when an inbound SMTP envelope parameter fails validation.
 * The proxy must respond with a 5xx code and close the connection.
 * See CVE-2025-59419 mitigation in SmtpEnvelopeValidator.
 */
public class SmtpEnvelopeViolationException extends SmtpProxyException {
    public SmtpEnvelopeViolationException(String message) { super(message); }
}
