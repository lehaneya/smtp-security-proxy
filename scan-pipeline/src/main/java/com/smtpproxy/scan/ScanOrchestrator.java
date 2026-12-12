package com.smtpproxy.scan;

import com.smtpproxy.common.engine.ScanEngine;
import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.ScanRequest;
import com.smtpproxy.common.model.ScanResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.ObjLongConsumer;

/**
 * Runs all registered scan engines in parallel and collects their results.
 *
 * <p>Each engine is invoked via {@link ScanEngine#scan(ScanRequest)} which returns a
 * {@link CompletableFuture}. The orchestrator applies a per-engine timeout and then
 * waits for all futures to complete with {@link CompletableFuture#allOf(CompletableFuture[])}.
 *
 * <p>The timeout per engine is the policy's {@code scanning.<engine>.timeout} when set, capped
 * at the orchestrator's global timeout ({@code SCAN_ENGINE_TIMEOUT_SECONDS}); otherwise the
 * global timeout. The cap keeps a customer setting from holding SMTP sessions open longer
 * than the operator allows.
 *
 * <p>If an engine fails or times out, its result is replaced with {@link ScanResult.EngineFailed},
 * which makes the proxy defer the message (fail closed, not open).
 *
 * <p>Thread-safe: stateless beyond the immutable engine list and timeout.
 */
public class ScanOrchestrator {

    private static final Logger log = LoggerFactory.getLogger(ScanOrchestrator.class);

    private final List<ScanEngine> engines;
    private final Duration engineTimeout;
    private final ObjLongConsumer<String> metricsSink;

    /**
     * @param engines        registered scan engines (order does not matter)
     * @param engineTimeout  maximum time each engine has to complete before it is timed out
     */
    public ScanOrchestrator(List<ScanEngine> engines, Duration engineTimeout) {
        this(engines, engineTimeout, null);
    }

    /**
     * @param metricsSink  optional callback that receives (engineName, elapsedNanos) after each
     *                     engine completes; used for Prometheus timer emission. Pass {@code null}
     *                     to disable metrics.
     */
    public ScanOrchestrator(List<ScanEngine> engines, Duration engineTimeout,
                            ObjLongConsumer<String> metricsSink) {
        this.engines = List.copyOf(engines);
        this.engineTimeout = engineTimeout;
        this.metricsSink = metricsSink;
    }

    /**
     * Scans the message with all engines in parallel and returns the collected results.
     * This method blocks the calling thread (expected to be a virtual thread) until
     * all engines complete or time out.
     *
     * @return list of results, one per engine (never empty if engines are registered)
     */
    public List<ScanResult> scan(ScanRequest request) {
        // Without a policy there is no scanning.ai section, so the AI check never runs.
        return runEngines(request, engines.stream().filter(e -> !e.engineName().equals("ai")).toList());
    }

    /**
     * Scans the message with only the engines the customer's policy enables. Engines the
     * policy disables are not called and contribute no result, so an unreachable but
     * disabled engine cannot fail the message closed.
     *
     * @param scanning the policy's {@code scanning} section; {@code null} runs every engine
     */
    public List<ScanResult> scan(ScanRequest request, CustomerPolicy.ScanningConfig scanning) {
        if (scanning == null) {
            return scan(request);
        }
        request = request.withScanning(scanning);
        var direction = request.envelope().direction();
        List<ScanEngine> enabled = engines.stream()
                .filter(e -> isEnabled(e.engineName(), scanning, direction))
                .toList();
        if (enabled.size() < engines.size()) {
            log.debug("[{}] Skipping engines disabled by policy: {}",
                    request.envelope().customerId(),
                    engines.stream().filter(e -> !enabled.contains(e))
                            .map(ScanEngine::engineName).toList());
        }
        return runEngines(request, enabled);
    }

    /**
     * Tells every engine the proxy is done with the message ({@link ScanEngine#finished}).
     * Call it once per scanned message, whatever happened to it.
     */
    public void finished(ScanRequest request, boolean delivered) {
        for (ScanEngine e : engines) {
            try {
                e.finished(request, delivered);
            } catch (RuntimeException ex) {
                log.warn("[{}] {} failed after the message: {}", request.envelope().customerId(),
                        e.engineName(), ex.toString());
            }
        }
    }

    /**
     * The timeout for the named engine: the policy's value when it is set and positive,
     * never more than {@code ceiling}.
     */
    static Duration timeoutFor(String engineName, CustomerPolicy.ScanningConfig scanning,
                               Duration ceiling) {
        if (scanning == null) return ceiling;
        Duration configured = switch (engineName) {
            case "clamav"   -> scanning.clamav()   != null ? scanning.clamav().timeout()   : null;
            case "presidio" -> scanning.presidio() != null ? scanning.presidio().timeout() : null;
            case "opennlp"  -> scanning.opennlp()  != null ? scanning.opennlp().timeout()  : null;
            case "ai"       -> scanning.ai() == null ? null
                    : scanning.ai().timeout() != null ? scanning.ai().timeout() : DEFAULT_AI_TIMEOUT;
            default -> null;
        };
        if (configured == null || configured.isZero() || configured.isNegative()) return ceiling;
        return configured.compareTo(ceiling) < 0 ? configured : ceiling;
    }

    /** Time the AI check gets when {@code scanning.ai.timeout} is omitted. */
    static final Duration DEFAULT_AI_TIMEOUT = Duration.ofSeconds(8);

    /**
     * Whether the policy enables the named engine. An engine whose section is missing
     * from the policy, or whose name the policy has no section for, stays enabled. The AI
     * check is the exception: it runs only when {@code scanning.ai.enabled} is set and the
     * policy lists checks for the message's direction (it costs tokens per message), or keeps
     * sender history ({@code scanning.ai.senderHistory}), which it then only records.
     */
    static boolean isEnabled(String engineName, CustomerPolicy.ScanningConfig scanning,
                             com.smtpproxy.common.model.MailDirection direction) {
        return switch (engineName) {
            case "ai"       -> scanning.ai() != null && scanning.ai().enabled()
                    && (!scanning.ai().checksFor(direction).isEmpty() || scanning.ai().senderHistory());
            case "clamav"   -> scanning.clamav()   == null || scanning.clamav().enabled();
            case "presidio" -> scanning.presidio() == null || scanning.presidio().enabled();
            case "opennlp"  -> scanning.opennlp()  == null || scanning.opennlp().enabled();
            case "tika"     -> scanning.tika()     == null || scanning.tika().enabled();
            default -> true;
        };
    }

    private List<ScanResult> runEngines(ScanRequest request, List<ScanEngine> engines) {
        if (engines.isEmpty()) {
            return List.of();
        }

        log.debug("[{}] Starting scan with {} engines",
                request.envelope().customerId(), engines.size());

        long startNanos = System.nanoTime();

        List<CompletableFuture<ScanResult>> futures = new ArrayList<>(engines.size());
        for (ScanEngine engine : engines) {
            long engineStartNanos = System.nanoTime();
            Duration timeout = timeoutFor(engine.engineName(), request.scanning(), engineTimeout);
            CompletableFuture<ScanResult> future = engine.scan(request)
                    .orTimeout(timeout.toMillis(), TimeUnit.MILLISECONDS)
                    .exceptionally(ex -> {
                        log.warn("[{}] Engine {} failed/timed out: {}",
                                request.envelope().customerId(), engine.engineName(), ex.getMessage());
                        return engine.failureResult(request, "Engine error: " + ex.getMessage());
                    })
                    .whenComplete((r, t) -> {
                        if (metricsSink != null) {
                            metricsSink.accept(engine.engineName(), System.nanoTime() - engineStartNanos);
                        }
                    });
            futures.add(future);
        }

        // Wait for all engines to complete
        CompletableFuture.allOf(futures.toArray(CompletableFuture[]::new)).join();

        List<ScanResult> results = futures.stream()
                .map(CompletableFuture::join)
                .toList();

        long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos);
        log.info("[{}] Scan complete in {}ms: {}",
                request.envelope().customerId(), elapsedMs, summarize(results));

        return results;
    }

    private static String summarize(List<ScanResult> results) {
        long clean = results.stream().filter(r -> r instanceof ScanResult.Clean).count();
        long threats = results.size() - clean;
        return clean + " clean, " + threats + " detections";
    }
}
