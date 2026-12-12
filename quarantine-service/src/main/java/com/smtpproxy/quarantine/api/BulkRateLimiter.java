package com.smtpproxy.quarantine.api;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Limits how often one tenant may bulk-release or bulk-delete: at most
 * {@code quarantine.bulk.max-per-minute} calls (each up to 100 ids) per tenant, as a token bucket
 * that refills evenly over the minute. Release and delete share one budget. Every caller
 * (the portal through management-api, an operator, a script with the service key) reaches the
 * bulk endpoints here, so one limit covers them all.
 *
 * <p>Counts are per pod and kept in memory; with several replicas the effective limit is that
 * many times higher, which still bounds a runaway client.
 */
@Component
public class BulkRateLimiter {

    /** The tenant has used its budget; {@link #retryAfter()} says when one more call is allowed. */
    public static class TooManyBulkCallsException extends RuntimeException {
        private final Duration retryAfter;

        TooManyBulkCallsException(Duration retryAfter) {
            super("Too many bulk quarantine actions; wait " + Math.max(1, ceilSeconds(retryAfter))
                    + "s before trying again");
            this.retryAfter = retryAfter;
        }

        public Duration retryAfter() { return retryAfter; }
    }

    private record Bucket(double tokens, Instant at) {}

    private final int perMinute;
    private final Clock clock;
    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();

    @Autowired
    public BulkRateLimiter(@Value("${quarantine.bulk.max-per-minute:10}") int perMinute) {
        this(perMinute, Clock.systemUTC());
    }

    BulkRateLimiter(int perMinute, Clock clock) {
        this.perMinute = perMinute;
        this.clock = clock;
    }

    /**
     * Takes one call from {@code customerId}'s budget. A limit of 0 or less turns limiting off.
     *
     * @throws TooManyBulkCallsException when the budget is spent
     */
    public void acquire(String customerId) {
        if (perMinute <= 0) return;
        Instant now = clock.instant();
        double perNano = perMinute / (double) Duration.ofMinutes(1).toNanos();
        Duration[] wait = new Duration[1];
        buckets.compute(customerId, (k, b) -> {
            double tokens = b == null ? perMinute
                    : Math.min(perMinute, b.tokens() + Duration.between(b.at(), now).toNanos() * perNano);
            if (tokens >= 1) return new Bucket(tokens - 1, now);
            wait[0] = Duration.ofNanos((long) Math.ceil((1 - tokens) / perNano));
            return new Bucket(tokens, now);
        });
        if (wait[0] != null) throw new TooManyBulkCallsException(wait[0]);
    }

    static long ceilSeconds(Duration d) {
        return (d.toMillis() + 999) / 1000;
    }
}
