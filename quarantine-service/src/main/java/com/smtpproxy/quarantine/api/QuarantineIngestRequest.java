package com.smtpproxy.quarantine.api;

import java.util.List;

/**
 * Request body for the quarantine ingest endpoint.
 *
 * <p>The raw RFC 5322 message bytes are transported as base64 so JSON clients can
 * send them without multipart framing. The smtp-proxy is the primary producer.
 *
 * <p>customerId is read from the URL path, not from the request body.
 */
public record QuarantineIngestRequest(
        String sender,
        List<String> recipients,
        String subject,
        String matchedRule,
        String scanResultsJson,
        long sizeBytes,
        String rawMessageBase64,
        Integer retentionSeconds,
        String direction,             // INBOUND or OUTBOUND — null for legacy
        String tlsProtocol,           // TLS of the arrival; all three null for plain text
        String tlsCipherSuite,
        String tlsNamedGroup
) {}
