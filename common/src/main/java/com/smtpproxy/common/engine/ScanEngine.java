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

    /**
     * The result recorded when this engine errors or times out. The default fails closed
     * ({@link ScanResult.EngineFailed}: the message is deferred); the AI engine follows the
     * tenant's {@code failMode} instead.
     */
    default ScanResult failureResult(ScanRequest request, String reason) {
        return new ScanResult.EngineFailed(engineName(), reason);
    }

    /**
     * Called once the proxy is done with a scanned message: {@code delivered} is true when it was
     * relayed to its recipients (allowed or tagged), false when it was rejected, quarantined,
     * deferred or failed. Engines that keep state per message (the AI engine's sender history)
     * act on it here. Must not block; the default does nothing.
     */
    default void finished(ScanRequest request, boolean delivered) {
    }
}
