package com.smtpproxy.proxy;

import com.smtpproxy.common.exception.SmtpEnvelopeViolationException;

import java.util.regex.Pattern;

/**
 * Validates SMTP envelope parameters before the session state machine processes them.
 *
 * <p><strong>CVE-2025-59419 mitigation:</strong> Rejects any MAIL FROM or RCPT TO
 * parameter containing CR, LF, null bytes, or their percent-encoded equivalents.
 * These can be used to inject arbitrary SMTP commands into the relay stream.
 *
 * <p>Call {@link #validateAddress(String)} on the raw parameter value BEFORE
 * storing it in the session or forwarding to any downstream system.
 */
final class SmtpEnvelopeValidator {

    private static final Pattern CRLF_PATTERN = Pattern.compile("[\r\n\u0000]");

    // Percent-encoded CR/LF/NUL (case-insensitive)
    private static final Pattern ENCODED_CRLF = Pattern.compile(
            "(?i)%0[dDaA]|%00"
    );

    // Simple address format: must be a printable ASCII string without control chars
    private static final Pattern CONTROL_CHARS = Pattern.compile("[\\x00-\\x1F\\x7F]");

    private SmtpEnvelopeValidator() {}

    /**
     * Validates an email address extracted from MAIL FROM or RCPT TO.
     *
     * @param address the address value (angle brackets already stripped)
     * @throws SmtpEnvelopeViolationException if the address contains illegal characters
     */
    static void validateAddress(String address) {
        if (address == null || address.isBlank()) {
            throw new SmtpEnvelopeViolationException("Empty address in envelope parameter");
        }
        if (CRLF_PATTERN.matcher(address).find()) {
            throw new SmtpEnvelopeViolationException(
                    "Envelope address contains CR/LF/NUL — possible SMTP injection attempt");
        }
        if (ENCODED_CRLF.matcher(address).find()) {
            throw new SmtpEnvelopeViolationException(
                    "Envelope address contains percent-encoded CR/LF — possible SMTP injection attempt");
        }
        if (CONTROL_CHARS.matcher(address).find()) {
            throw new SmtpEnvelopeViolationException(
                    "Envelope address contains control characters");
        }
        if (address.length() > 320) {
            // RFC 5321 section 4.5.3 limits the forward-path to 256 chars, but allow a bit more
            throw new SmtpEnvelopeViolationException("Envelope address exceeds maximum length");
        }
    }

    /**
     * Checks a whole MAIL FROM / RCPT TO parameter string, including any ESMTP parameters
     * after the address (e.g. {@code SIZE=}), for CR/LF/NUL, their percent-encoded forms and
     * other control characters. Those parameters aren't forwarded, but rejecting them keeps the
     * CVE-2025-59419 check as strict as when the whole string was treated as the address.
     */
    static void validateParameters(String raw) {
        if (raw == null) return;
        if (CRLF_PATTERN.matcher(raw).find() || ENCODED_CRLF.matcher(raw).find()
                || CONTROL_CHARS.matcher(raw).find()) {
            throw new SmtpEnvelopeViolationException(
                    "Envelope parameters contain CR/LF/NUL or control characters — possible SMTP injection attempt");
        }
    }

    /**
     * Extracts the email address from an angle-bracket-delimited string.
     * e.g. {@code <user@example.com>} → {@code user@example.com}
     * Also handles bare addresses without angle brackets. ESMTP parameters after the address
     * (RFC 1869, e.g. {@code SIZE=}) are not part of it and are dropped.
     */
    static String extractAddress(String raw) {
        if (raw == null) return "";
        raw = raw.trim();
        if (raw.startsWith("<")) {
            // "<addr> SIZE=123 BODY=8BITMIME": the address ends at the first '>'.
            int close = raw.indexOf('>');
            return close > 0 ? raw.substring(1, close) : raw;
        }
        int space = raw.indexOf(' ');
        return space > 0 ? raw.substring(0, space) : raw;
    }
}
