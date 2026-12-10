package com.smtpproxy.scan;

import com.smtpproxy.common.engine.ScanEngine;
import com.smtpproxy.common.model.ScanRequest;
import com.smtpproxy.common.model.ScanResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.SSLContext;
import java.io.InputStream;
import java.security.NoSuchAlgorithmException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;

/**
 * Scan engine that streams message data to a ClamAV daemon via the INSTREAM protocol.
 *
 * <p>{@link ClamdClient} opens a connection to clamd (plain TCP, or TLS to a terminator in
 * front of it), sends {@code zINSTREAM}, streams the file in chunks and reads the reply.
 * A clamd {@code ERROR} reply, or a failure to talk to clamd, is {@code SuspiciousContent}.
 *
 * <p>Thread-safe: every scan opens its own connection.
 */
public class ClamAvScanEngine implements ScanEngine {

    private static final Logger log = LoggerFactory.getLogger(ClamAvScanEngine.class);
    private static final String ENGINE_NAME = "clamav";
    private static final String CLEAN_REPLY = "OK";

    private final ClamdClient clamd;
    private final ExecutorService executor;

    /**
     * @param host     clamd hostname (e.g. "clamav.scanning.svc.cluster.local")
     * @param port     clamd port (default 3310)
     * @param timeout  socket timeout in milliseconds
     * @param executor virtual thread executor for async scan
     */
    public ClamAvScanEngine(String host, int port, int timeout, ExecutorService executor) {
        this(host, port, timeout, false, executor);
    }

    /**
     * @param tls connect over TLS (to a TLS terminator in front of clamd), verifying its
     *            certificate against the JVM default trust
     */
    public ClamAvScanEngine(String host, int port, int timeout, boolean tls, ExecutorService executor) {
        try {
            this.clamd = new ClamdClient(host, port, timeout,
                    tls ? SSLContext.getDefault().getSocketFactory() : null);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("No default TLS context", e);
        }
        this.executor = executor;
    }

    @Override
    public String engineName() {
        return ENGINE_NAME;
    }

    @Override
    public CompletableFuture<ScanResult> scan(ScanRequest request) {
        return CompletableFuture.supplyAsync(() -> doScan(request), executor);
    }

    private ScanResult doScan(ScanRequest request) {
        try (InputStream is = request.openDataStream()) {
            String result = clamd.scan(is);

            if (result.endsWith(" ERROR") || !(result.endsWith(CLEAN_REPLY) || result.endsWith(" FOUND"))) {
                log.error("[{}] ClamAV error: {}", request.envelope().customerId(), result);
                return new ScanResult.EngineFailed(ENGINE_NAME, "ClamAV error: " + result);
            }
            if (result.endsWith(CLEAN_REPLY)) {
                log.debug("[{}] ClamAV: clean", request.envelope().customerId());
                return new ScanResult.Clean(ENGINE_NAME);
            }

            // ClamAV returns "stream: <signature> FOUND"
            String signature = extractSignature(result);
            log.info("[{}] ClamAV: malware detected — {}", request.envelope().customerId(), signature);
            return new ScanResult.MalwareFound(ENGINE_NAME, signature);
        } catch (Exception e) {
            log.error("[{}] ClamAV scan failed: {}", request.envelope().customerId(), e.getMessage());
            return new ScanResult.EngineFailed(ENGINE_NAME, "Scan engine error: " + e.getMessage());
        }
    }

    private static String extractSignature(String reply) {
        // Format: "stream: Win.Test.EICAR_HDB-1 FOUND"
        if (reply.startsWith("stream:")) {
            String body = reply.substring("stream:".length()).trim();
            if (body.endsWith("FOUND")) {
                return body.substring(0, body.length() - "FOUND".length()).trim();
            }
        }
        return reply;
    }
}
