package com.smtpproxy.policy;

import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.PolicyRule;
import com.smtpproxy.common.model.ScanResult;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

/**
 * Abstraction over the quarantine backend. Phase 5 will provide a Postgres + S3
 * implementation; Phase 4 ships {@link InMemoryQuarantineStore} as the default.
 */
public interface QuarantineStore {
    /**
     * @param retention how long to keep the message, from the policy's
     *                  {@code quarantine.retentionDays}; {@code null} uses the backend's default
     * @return opaque quarantine id (UUID, storage key, etc.) for logging
     */
    String store(EmailEnvelope envelope, Path dataFile, List<ScanResult> scanResults,
                 PolicyRule matchedRule, Duration retention) throws IOException;

    /** Stores with the backend's default retention. */
    default String store(EmailEnvelope envelope, Path dataFile,
                         List<ScanResult> scanResults, PolicyRule matchedRule) throws IOException {
        return store(envelope, dataFile, scanResults, matchedRule, null);
    }
}
