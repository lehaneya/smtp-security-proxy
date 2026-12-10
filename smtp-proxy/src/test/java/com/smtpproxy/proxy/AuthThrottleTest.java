package com.smtpproxy.proxy;

import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AuthThrottleTest {

    /** A clock the test moves by hand. */
    static final class MutableClock extends Clock {
        Instant now = Instant.parse("2026-12-07T10:00:00Z");
        @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    private final MutableClock clock = new MutableClock();
    private final AuthThrottle throttle =
            new AuthThrottle(new AuthThrottle.Settings(3, Duration.ofMinutes(15), 2, 1), clock);

    @Test
    void locksAnAddressAfterTooManyFailuresUntilTheWindowEnds() throws Exception {
        InetAddress a = InetAddress.getByName("203.0.113.7");
        throttle.recordFailure(a);
        throttle.recordFailure(a);
        assertThat(throttle.lockedFor(a)).isNull();

        throttle.recordFailure(a);
        assertThat(throttle.lockedFor(a)).isEqualTo(Duration.ofMinutes(15));

        clock.now = clock.now.plus(Duration.ofMinutes(10));
        assertThat(throttle.lockedFor(a)).isEqualTo(Duration.ofMinutes(5));

        clock.now = clock.now.plus(Duration.ofMinutes(5));
        assertThat(throttle.lockedFor(a)).isNull();

        // A new window starts from scratch.
        throttle.recordFailure(a);
        assertThat(throttle.lockedFor(a)).isNull();
    }

    @Test
    void otherAddressesAreNotAffected() throws Exception {
        InetAddress a = InetAddress.getByName("203.0.113.7");
        for (int i = 0; i < 3; i++) throttle.recordFailure(a);
        assertThat(throttle.lockedFor(InetAddress.getByName("203.0.113.8"))).isNull();
    }

    @Test
    void ipv6IsCountedPerSlash64() throws Exception {
        throttle.recordFailure(InetAddress.getByName("2001:db8:1:2::1"));
        throttle.recordFailure(InetAddress.getByName("2001:db8:1:2::2"));
        throttle.recordFailure(InetAddress.getByName("2001:db8:1:2:ffff::3"));
        assertThat(throttle.lockedFor(InetAddress.getByName("2001:db8:1:2::99"))).isNotNull();
        assertThat(throttle.lockedFor(InetAddress.getByName("2001:db8:1:3::1"))).isNull();
    }

    @Test
    void sessionLimit() {
        assertThat(throttle.sessionExhausted(1)).isFalse();
        assertThat(throttle.sessionExhausted(2)).isTrue();
    }

    @Test
    void concurrentChecksAreCapped() throws Exception {
        assertThat(throttle.tryAcquireCheck(Duration.ZERO)).isTrue();
        assertThat(throttle.tryAcquireCheck(Duration.ofMillis(20))).isFalse();
        throttle.releaseCheck();
        assertThat(throttle.tryAcquireCheck(Duration.ZERO)).isTrue();
    }

    @Test
    void expiredEntriesArePrunedWhenFull() throws Exception {
        AuthThrottle t = new AuthThrottle(new AuthThrottle.Settings(3, Duration.ofMinutes(1), 2, 1), clock);
        for (int i = 0; i < AuthThrottle.MAX_TRACKED; i++) {
            t.recordFailure(InetAddress.getByAddress(new byte[]{10, (byte) (i >> 16), (byte) (i >> 8), (byte) i}));
        }
        assertThat(t.tracked()).isEqualTo(AuthThrottle.MAX_TRACKED);
        clock.now = clock.now.plus(Duration.ofMinutes(2));
        t.recordFailure(InetAddress.getByName("203.0.113.7"));
        assertThat(t.tracked()).isEqualTo(1);
    }

    @Test
    void rejectsNonPositiveLimits() {
        assertThatThrownBy(() -> new AuthThrottle.Settings(0, Duration.ofMinutes(1), 1, 1))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AuthThrottle.Settings(1, Duration.ZERO, 1, 1))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void keyForUnknownAddress() {
        assertThat(AuthThrottle.key(null)).isEqualTo("unknown");
    }
}
