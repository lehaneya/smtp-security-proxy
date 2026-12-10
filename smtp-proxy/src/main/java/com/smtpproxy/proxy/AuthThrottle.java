package com.smtpproxy.proxy;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/**
 * Slows down password guessing on the submission port.
 * <ul>
 *   <li><b>Per client address:</b> after {@code maxFailuresPerIp} failed AUTH attempts within
 *       {@code window}, the address is locked out until that window ends. IPv6 clients are
 *       counted per /64, because one host usually holds a whole /64.</li>
 *   <li><b>Per connection:</b> the session is closed after {@code maxFailuresPerSession}
 *       failures, so one connection can't keep guessing.</li>
 *   <li><b>Concurrent checks:</b> at most {@code maxConcurrentChecks} bcrypt checks run at
 *       once, so a flood of AUTH attempts can't use up every CPU.</li>
 * </ul>
 * Failures are not tied to a user name, so an attacker can't lock a real user out by guessing
 * their password from another address.
 *
 * <p>Needs the real client address: behind a load balancer that rewrites the source address,
 * every client would share one counter (see {@code service.externalTrafficPolicy} in the Helm
 * chart). Thread-safe; state is per process, so each replica counts on its own.
 */
public final class AuthThrottle {

    private static final Logger log = LoggerFactory.getLogger(AuthThrottle.class);

    /** Addresses tracked at most; beyond this, expired entries are pruned and new ones skipped. */
    static final int MAX_TRACKED = 100_000;

    /**
     * @param maxFailuresPerIp      failures allowed per address (or IPv6 /64) within {@code window}
     * @param window                counting window, which is also how long a lockout lasts
     * @param maxFailuresPerSession failures after which the connection is closed
     * @param maxConcurrentChecks   bcrypt checks allowed to run at the same time
     */
    public record Settings(int maxFailuresPerIp, Duration window, int maxFailuresPerSession,
                           int maxConcurrentChecks) {
        public Settings {
            if (maxFailuresPerIp < 1 || maxFailuresPerSession < 1 || maxConcurrentChecks < 1
                    || window == null || window.isNegative() || window.isZero()) {
                throw new IllegalArgumentException("AUTH throttle limits must be positive");
            }
        }

        public static Settings defaults() {
            return new Settings(10, Duration.ofMinutes(15), 3, defaultConcurrency());
        }

        /**
         * From {@code SMTP_AUTH_MAX_FAILURES}, {@code SMTP_AUTH_LOCKOUT_SECONDS},
         * {@code SMTP_AUTH_MAX_FAILURES_PER_SESSION} and {@code SMTP_AUTH_MAX_CONCURRENT_CHECKS}.
         */
        public static Settings fromEnvironment() {
            Settings d = defaults();
            return new Settings(
                    intEnv("SMTP_AUTH_MAX_FAILURES", d.maxFailuresPerIp()),
                    Duration.ofSeconds(intEnv("SMTP_AUTH_LOCKOUT_SECONDS", (int) d.window().toSeconds())),
                    intEnv("SMTP_AUTH_MAX_FAILURES_PER_SESSION", d.maxFailuresPerSession()),
                    intEnv("SMTP_AUTH_MAX_CONCURRENT_CHECKS", d.maxConcurrentChecks()));
        }

        private static int defaultConcurrency() {
            return Math.max(2, Runtime.getRuntime().availableProcessors() * 2);
        }

        private static int intEnv(String key, int defaultValue) {
            String v = System.getenv(key);
            if (v == null || v.isBlank()) return defaultValue;
            try {
                return Integer.parseInt(v.trim());
            } catch (NumberFormatException e) {
                log.warn("{}={} is not a number; using {}", key, v, defaultValue);
                return defaultValue;
            }
        }
    }

    /** Failures counted for one address since {@code start}. */
    private record Window(Instant start, int failures) {}

    private final Settings settings;
    private final Clock clock;
    private final Map<String, Window> failures = new ConcurrentHashMap<>();
    private final Semaphore checks;

    public AuthThrottle(Settings settings) {
        this(settings, Clock.systemUTC());
    }

    AuthThrottle(Settings settings, Clock clock) {
        this.settings = settings;
        this.clock = clock;
        this.checks = new Semaphore(settings.maxConcurrentChecks(), true);
    }

    public Settings settings() { return settings; }

    /** How long {@code client} must wait before trying again, or {@code null} when it may try now. */
    public Duration lockedFor(InetAddress client) {
        Window w = failures.get(key(client));
        if (w == null) return null;
        Instant now = clock.instant();
        Instant end = w.start().plus(settings.window());
        if (!now.isBefore(end)) return null;
        return w.failures() >= settings.maxFailuresPerIp() ? Duration.between(now, end) : null;
    }

    /** Counts a failed attempt from {@code client}. */
    public void recordFailure(InetAddress client) {
        String key = key(client);
        Instant now = clock.instant();
        if (!failures.containsKey(key) && failures.size() >= MAX_TRACKED) {
            prune(now);
            if (failures.size() >= MAX_TRACKED) {
                log.warn("AUTH throttle is tracking {} addresses; not counting {}", MAX_TRACKED, key);
                return;
            }
        }
        Window w = failures.compute(key, (k, old) ->
                old == null || !now.isBefore(old.start().plus(settings.window()))
                        ? new Window(now, 1)
                        : new Window(old.start(), old.failures() + 1));
        if (w.failures() == settings.maxFailuresPerIp()) {
            log.warn("AUTH locked out {} for {}s after {} failures", key,
                    settings.window().toSeconds(), w.failures());
        }
    }

    /** Whether a session with {@code sessionFailures} failures must be closed. */
    public boolean sessionExhausted(int sessionFailures) {
        return sessionFailures >= settings.maxFailuresPerSession();
    }

    /**
     * Takes a slot for one password check, waiting up to {@code wait}.
     *
     * @return false when no slot came free in time; {@link #releaseCheck()} only after true
     */
    public boolean tryAcquireCheck(Duration wait) throws InterruptedException {
        return checks.tryAcquire(wait.toMillis(), TimeUnit.MILLISECONDS);
    }

    public void releaseCheck() {
        checks.release();
    }

    /** Addresses currently tracked (tests). */
    int tracked() {
        return failures.size();
    }

    private void prune(Instant now) {
        failures.values().removeIf(w -> !now.isBefore(w.start().plus(settings.window())));
    }

    /** IPv4 address as is; IPv6 by its /64 prefix; {@code "unknown"} when there is none. */
    static String key(InetAddress a) {
        if (a == null) return "unknown";
        if (a instanceof Inet6Address) {
            byte[] b = a.getAddress();
            return HexFormat.of().formatHex(b, 0, 8) + "::/64";
        }
        return a.getHostAddress();
    }
}
