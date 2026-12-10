package com.smtpproxy.common.model;

import com.smtpproxy.common.tls.TlsInfo;

import java.time.Instant;
import java.util.List;

/**
 * Immutable SMTP envelope extracted from an SMTP connection.
 * Does not include message body — that lives on disk as a temp file.
 */
public record EmailEnvelope(
        String customerId,
        MailDirection direction,
        String sender,
        List<String> recipients,
        String messageId,
        long sizeBytes,
        Instant receivedAt,
        /** TLS of the connection the message arrived on; {@code null} for plain text or not known. */
        TlsInfo receivedTls
) {
    public EmailEnvelope {
        recipients = List.copyOf(recipients); // defensive copy
    }

    /** An envelope with no record of how it arrived (notices, releases, tests). */
    public EmailEnvelope(String customerId, MailDirection direction, String sender, List<String> recipients,
                         String messageId, long sizeBytes, Instant receivedAt) {
        this(customerId, direction, sender, recipients, messageId, sizeBytes, receivedAt, null);
    }
}
