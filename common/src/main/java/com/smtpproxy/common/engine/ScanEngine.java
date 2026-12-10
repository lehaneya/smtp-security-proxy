package com.smtpproxy.common.engine;

import com.smtpproxy.common.model.ScanRequest;
import com.smtpproxy.common.model.ScanResult;

import java.util.concurrent.CompletableFuture;

/**
 * Contract for all scan engines (ClamAV, Presidio, Tika, OpenNLP).
 * Implementations must be thread-safe — multiple requests may run concurrently
 * on virtual threads.
 */
public interface ScanEngine {

    /** Human-readable engine identifier used in log and result records. */
    String engineName();

    /**
     * Scan the message asynchronously. The returned future completes on the
     * virtual thread executor — do NOT block the Netty event loop on it.
     *
     * <p>If the engine is disabled via configuration it should return
     * {@code CompletableFuture.completedFuture(new ScanResult.Clean(engineName()))}.
     */
    CompletableFuture<ScanResult> scan(ScanRequest request);
}
