package com.smtpproxy.common.model;

import com.smtpproxy.common.ai.AiCategory;
import com.smtpproxy.common.ai.AiSeverity;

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
        ScanResult.EngineFailed,
        ScanResult.AiFinding,
        ScanResult.Unscanned {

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

    /**
     * What the AI inspection reported (Phase 10): one entry per flagged category, at most one
     * per category. Matches {@code AI_FINDING} rules. An AI check that flagged nothing gives
     * {@link Clean} instead.
     */
    record AiFinding(String engineName, List<Finding> findings) implements ScanResult {
        public AiFinding {
            findings = List.copyOf(findings);
        }

        /**
         * @param confidence 0 to 1
         * @param reason     names the requested action and the claimed identity; never quotes the message
         */
        public record Finding(AiCategory category, double confidence, AiSeverity severity, String reason) {}
    }

    /**
     * The AI check could not run and the tenant's {@code scanning.ai.failMode} is {@code OPEN}.
     * Matches no rule and, unlike {@link EngineFailed}, doesn't defer the message: it is
     * delivered (or handled by the other engines' results) with {@code X-SmtpProxy-AI: unscanned}.
     */
    record Unscanned(String engineName, String reason) implements ScanResult {}
}
