package com.smtpproxy.common.model;

import java.util.List;

/**
 * Result from a single scan engine. Sealed so the compiler enforces exhaustive
 * pattern matching in the policy evaluator.
 */
public sealed interface ScanResult permits
        ScanResult.Clean,
        ScanResult.MalwareFound,
        ScanResult.PiiDetected,
        ScanResult.BlockedMimeType,
        ScanResult.SuspiciousContent,
        ScanResult.EngineFailed {

    String engineName();

    record Clean(String engineName) implements ScanResult {}

    record MalwareFound(String engineName, String signature) implements ScanResult {}

    record PiiDetected(
            String engineName,
            List<String> entityTypes,
            double maxConfidence
    ) implements ScanResult {
        public PiiDetected {
            entityTypes = List.copyOf(entityTypes);
        }
    }

    /** The message or an attachment has a MIME type on the blocklist. Matches {@code BLOCKED_MIME_TYPE} rules. */
    record BlockedMimeType(String engineName, String mimeType) implements ScanResult {}

    /**
     * Content an engine looked at and could not clear, such as too many MIME parts or an
     * attachment over {@code maxAttachmentBytes}. Matches {@code SUSPICIOUS_CONTENT} rules only.
     */
    record SuspiciousContent(String engineName, String reason) implements ScanResult {}

    /**
     * The engine could not scan the message: it errored, timed out or was unreachable. Matches
     * no rule. Unless another result already makes a rule reject or quarantine the message, the
     * proxy answers 451 so the sender retries, and never relays mail that wasn't fully scanned.
     */
    record EngineFailed(String engineName, String reason) implements ScanResult {}
}
