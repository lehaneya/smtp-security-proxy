package com.smtpproxy.quarantine.api;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

class BulkRateLimiterTest {

    /** A clock the test moves by hand. */
    private static final class MutableClock extends Clock {
        Instant now = Instant.parse("2026-12-11T12:00:00Z");
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    @Test
    void allowsTheBudgetThenRefusesUntilItRefills() {
        MutableClock clock = new MutableClock();
        BulkRateLimiter limiter = new BulkRateLimiter(3, clock);
        for (int i = 0; i < 3; i++) limiter.acquire("acme");

        assertThatThrownBy(() -> limiter.acquire("acme"))
                .isInstanceOf(BulkRateLimiter.TooManyBulkCallsException.class)
                .satisfies(e -> org.assertj.core.api.Assertions.assertThat(
                        ((BulkRateLimiter.TooManyBulkCallsException) e).retryAfter()).isEqualTo(Duration.ofSeconds(20)));

        // Other tenants have their own budget.
        limiter.acquire("globex");

        // One call's worth refills in 60s / 3.
        clock.now = clock.now.plusSeconds(20);
        limiter.acquire("acme");
        assertThatThrownBy(() -> limiter.acquire("acme"))
                .isInstanceOf(BulkRateLimiter.TooManyBulkCallsException.class);
    }

    @Test
    void zeroTurnsLimitingOff() {
        BulkRateLimiter limiter = new BulkRateLimiter(0, new MutableClock());
        for (int i = 0; i < 1000; i++) limiter.acquire("acme");
    }
}
