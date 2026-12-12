package com.smtpproxy.proxy.metrics;

import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.model.PolicyAction;
import com.smtpproxy.common.tls.TlsInfo;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Timer;
import io.micrometer.prometheusmetrics.PrometheusConfig;
import io.micrometer.prometheusmetrics.PrometheusMeterRegistry;

import java.util.concurrent.TimeUnit;

/**
 * Micrometer-backed metrics for the SMTP proxy. Exposes counters for messages
 * received/rejected/quarantined and a per-engine scan duration timer.
 *
 * <p>The underlying {@link PrometheusMeterRegistry} is scraped via {@link MetricsHttpServer}
 * on the configured metrics port.
 */
public final class ProxyMetrics {

    private final PrometheusMeterRegistry registry;

    public ProxyMetrics(String customerId) {
        this.registry = new PrometheusMeterRegistry(PrometheusConfig.DEFAULT);
        this.registry.config().commonTags("customer", customerId);
    }

    public PrometheusMeterRegistry registry() { return registry; }

    public void incReceived(MailDirection direction) {
        incReceived(direction, null);
    }

    /**
     * Counts a received message, tagged with how its connection's key exchange was protected:
     * {@code tls_kex_class} is {@code pqc} (hybrid ML-KEM), {@code classical} or {@code none}.
     */
    public void incReceived(MailDirection direction, TlsInfo tls) {
        Counter.builder("smtp_messages_received_total")
                .description("SMTP messages accepted for processing (post-DATA)")
                .tag("direction", directionTag(direction))
                .tag("tls_kex_class", TlsInfo.classOf(tls).label())
                .register(registry)
                .increment();
    }

    /** Counts a message relayed downstream, tagged with the relay hop's key-exchange class. */
    public void incRelayed(MailDirection direction, TlsInfo tls) {
        Counter.builder("smtp_relay_messages_total")
                .description("Messages delivered to the upstream MTA, by the relay hop's TLS key exchange")
                .tag("direction", directionTag(direction))
                .tag("tls_kex_class", TlsInfo.classOf(tls).label())
                .register(registry)
                .increment();
    }

    public void recordDecision(PolicyAction action, MailDirection direction) {
        String dir = directionTag(direction);
        if (action == null) { incCounter("smtp_messages_accepted_total", "SMTP messages relayed downstream", dir); return; }
        switch (action) {
            case REJECT -> incCounter("smtp_messages_rejected_total", "SMTP messages rejected by policy or scan", dir);
            case QUARANTINE -> incCounter("smtp_messages_quarantined_total", "SMTP messages placed in quarantine", dir);
            case ALLOW, TAG_AND_FORWARD, WEBHOOK_ALERT -> incCounter("smtp_messages_accepted_total", "SMTP messages relayed downstream", dir);
        }
    }

    private void incCounter(String name, String description, String direction) {
        Counter.builder(name)
                .description(description)
                .tag("direction", direction)
                .register(registry)
                .increment();
    }

    private static String directionTag(MailDirection direction) {
        return direction != null ? direction.name().toLowerCase() : "unknown";
    }

    /**
     * Counts an SMTP AUTH attempt on the submission port by {@code result}: {@code ok},
     * {@code invalid}, {@code locked} (address locked out, no check run), {@code busy} (too many
     * checks running) or {@code unavailable} (users not loaded).
     */
    /**
     * {@code smtp_ai_unscanned_total{direction,reason}}: the AI check failed open (gateway down,
     * timeout, no budget left) and the message went on without it (10e).
     */
    public void incAiUnscanned(MailDirection direction, String reason) {
        Counter.builder("smtp_ai_unscanned_total")
                .tag("direction", direction != null ? direction.name().toLowerCase() : "unknown")
                .tag("reason", aiReason(reason))
                .register(registry).increment();
    }

    /** A small fixed set of labels from the engine's free-text reason. */
    static String aiReason(String reason) {
        String r = reason == null ? "" : reason;
        if (r.contains("BUDGET_EXHAUSTED")) return "budget_exhausted";
        if (r.contains("NO_AI_ADDON")) return "no_addon";
        if (r.contains("not configured") || r.contains("UNCONFIGURED")) return "not_configured";
        if (r.contains("timed out") || r.contains("TIMEOUT")) return "timeout";
        if (r.contains("RATE_LIMITED")) return "rate_limited";
        if (r.contains("gateway HTTP")) return "gateway_error";
        if (r.contains("gateway call failed")) return "unreachable";
        return "other";
    }

    public void incAuth(String result) {
        Counter.builder("smtp_auth_attempts_total")
                .description("SMTP AUTH attempts on the submission port, by result")
                .tag("result", result)
                .register(registry)
                .increment();
    }

    /** Counts a message turned away with 451 because no valid policy is loaded. */
    public void incDeferred(MailDirection direction) {
        incDeferred(direction, "policy_unavailable");
    }

    /**
     * Counts a message turned away with 451. {@code reason} is {@code policy_unavailable} (no
     * valid policy loaded) or {@code scan_failed} (a scan engine errored or timed out).
     */
    public void incDeferred(MailDirection direction, String reason) {
        Counter.builder("smtp_messages_deferred_total")
                .description("SMTP messages deferred with 451, by reason")
                .tag("direction", directionTag(direction))
                .tag("reason", reason)
                .register(registry)
                .increment();
    }

    /** Registers {@code smtp_policy_loaded}: 1 while a valid policy is active, 0 while mail is deferred. */
    public void registerPolicyLoadedGauge(java.util.function.BooleanSupplier loaded) {
        io.micrometer.core.instrument.Gauge.builder("smtp_policy_loaded", () -> loaded.getAsBoolean() ? 1 : 0)
                .description("1 when a valid policy is loaded; 0 while mail is deferred for lack of one")
                .register(registry);
    }

    /**
     * Registers {@code smtp_policy_version}: the version of the active policy (the management
     * API's {@code X-Policy-Version}, or the file policy's {@code version}); 0 while none is loaded.
     * A proxy whose value is below the API's current version hasn't picked up the latest change.
     */
    public void registerPolicyVersionGauge(java.util.function.LongSupplier version) {
        io.micrometer.core.instrument.Gauge.builder("smtp_policy_version", () -> version.getAsLong())
                .description("Version of the policy this proxy has applied; 0 while none is loaded")
                .register(registry);
    }

    public void recordScanDuration(String engine, long nanos) {
        Timer.builder("smtp_scan_duration_seconds")
                .description("Scan engine duration")
                .tag("engine", engine)
                .publishPercentileHistogram()
                .register(registry)
                .record(nanos, TimeUnit.NANOSECONDS);
    }

    public void registerQuarantineGauge(java.util.function.ToDoubleFunction<Object> fn, Object holder) {
        io.micrometer.core.instrument.Gauge.builder("smtp_quarantine_size_total", holder, fn)
                .description("Current number of quarantined messages")
                .register(registry);
    }
}
