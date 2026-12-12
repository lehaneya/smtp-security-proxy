package com.smtpproxy.management.policy;

import com.smtpproxy.common.relay.SmtpRelayClient;
import com.smtpproxy.common.relay.SmtpRelayConfig;
import com.smtpproxy.common.relay.SmtpRelayConfig.TlsMode;
import com.smtpproxy.common.tls.TlsInfo;
import io.swagger.v3.oas.annotations.media.Schema;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.net.ssl.SSLHandshakeException;
import java.io.IOException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.security.cert.CertificateException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * Pre-flight check for {@code requirePqcKeyExchange} (Phase 12g, #85): can a relay host do a
 * hybrid post-quantum key exchange? With the switch on, a host that can't gets no mail at all
 * (every delivery is deferred with 451), so a customer checks the host before turning it on.
 *
 * <p>The check speaks SMTP up to STARTTLS and the TLS handshake, exactly as a delivery with the
 * switch on would (TLS 1.3, hybrid groups only, verified certificate), then quits; no mail is
 * sent. When that handshake fails, a second connection with the ordinary group list tells the
 * customer what the host does support (for example x25519 only), or why TLS fails altogether.
 *
 * <p>The check runs from the management API, not from the tenant's proxy, so a relay that only
 * accepts connections from the proxy's address may answer differently. Like
 * {@link WebhookTester} it connects to a host the customer chose, so a host resolving to a
 * private or internal address is refused unless
 * {@code management.relay-check.allow-private-addresses} is on (development only), timeouts are
 * short and each tenant may check once per {@code management.relay-check.min-interval}. The
 * address check and the connection resolve the name separately (DNS rebinding isn't caught
 * here; the network policy is the backstop). Only a summary of what failed is returned, never
 * the server's replies.
 */
@Service
public class RelayPqcChecker {

    private static final Logger log = LoggerFactory.getLogger(RelayPqcChecker.class);

    /** A DNS name or an IP literal; no spaces, schemes, paths or ports. */
    /** {@code SmtpRelayClient}'s "Expected 250 for EHLO but got: 421 …". */
    private static final Pattern REFUSED = Pattern.compile("Expected \\d{3} for (upstream greeting|EHLO|STARTTLS)(?: after STARTTLS)? but got: (\\d{3})\\b.*", Pattern.DOTALL);

    private static final Pattern HOST = Pattern.compile("[A-Za-z0-9._:\\-]{1,253}");

    /**
     * @param postQuantum  the host completed a hybrid post-quantum key exchange: safe to turn
     *                     {@code requirePqcKeyExchange} on
     * @param protocol     TLS version negotiated (by the hybrid attempt, or else the fallback), or null
     * @param cipherSuite  cipher suite negotiated, or null
     * @param namedGroup   key-exchange group negotiated, or null when TLS failed or it couldn't be read
     * @param error        why the host isn't ready for the switch, or null when it is
     */
    @Schema(name = "RelayPqcCheckResult")
    public record Result(String host, int port, boolean postQuantum, String protocol, String cipherSuite,
                         String namedGroup, String error, long durationMs) {}

    /** The tenant checked less than {@code min-interval} ago. */
    public static class TooSoonException extends RuntimeException {
        private final Duration retryAfter;
        TooSoonException(Duration retryAfter) {
            super("Wait " + Math.max(1, retryAfter.toSeconds()) + "s before checking a relay again");
            this.retryAfter = retryAfter;
        }
        public Duration retryAfter() { return retryAfter; }
    }

    /**
     * One TLS handshake to {@code host:port}, greeting with {@code ehloName}: hybrid-only when
     * {@code pqcOnly}, the usual groups otherwise.
     */
    @FunctionalInterface
    interface Prober {
        TlsInfo handshake(String ehloName, String host, int port, boolean pqcOnly) throws IOException;
    }

    private final Prober prober;
    private final String defaultEhloName;
    private final boolean allowPrivate;
    private final Duration minInterval;
    private final Clock clock;
    private final Map<String, Instant> lastCheck = new ConcurrentHashMap<>();

    @Autowired
    public RelayPqcChecker(@Value("${management.relay-check.allow-private-addresses:false}") boolean allowPrivate,
                           @Value("${management.relay-check.min-interval:PT5S}") Duration minInterval,
                           @Value("${management.relay-check.timeout:PT10S}") Duration timeout,
                           @Value("${management.relay-check.ehlo-name:}") String defaultEhloName) {
        this((ehlo, host, port, pqcOnly) -> new SmtpRelayClient(new SmtpRelayConfig(
                        ehlo, host, port, TlsMode.REQUIRED, false, pqcOnly)).checkTls(timeout),
                defaultEhloName == null || defaultEhloName.isBlank() ? localHostName() : defaultEhloName.trim(),
                allowPrivate, minInterval, Clock.systemUTC());
    }

    /** This machine's canonical name; a bare "localhost" is refused by some relays (Gmail's). */
    private static String localHostName() {
        try {
            return InetAddress.getLocalHost().getCanonicalHostName();
        } catch (UnknownHostException e) {
            return "localhost";
        }
    }

    RelayPqcChecker(Prober prober, String defaultEhloName, boolean allowPrivate, Duration minInterval, Clock clock) {
        this.prober = prober;
        this.defaultEhloName = defaultEhloName;
        this.allowPrivate = allowPrivate;
        this.minInterval = minInterval;
        this.clock = clock;
    }

    /**
     * Checks {@code host:port}.
     *
     * @param ehloName the name to greet with, normally the tenant proxy's host name (some relays,
     *                 Gmail's among them, refuse a bare {@code localhost}); null or blank uses
     *                 {@code management.relay-check.ehlo-name}, or else this machine's name
     * @param port     0 or null means 25, like a policy relay block
     * @throws TooSoonException when this tenant checked less than {@code min-interval} ago
     */
    public Result check(String customerId, String ehloName, String host, Integer port) {
        String ehlo = ehloName == null || ehloName.isBlank() ? defaultEhloName : ehloName.trim();
        String h = host == null ? "" : host.trim();
        int p = port == null || port == 0 ? 25 : port;
        if (!HOST.matcher(h).matches()) {
            return refused(h, p, "Give a host name or IP address, without a scheme or port");
        }
        if (p < 1 || p > 65535) {
            return refused(h, p, "The port must be between 1 and 65535");
        }
        claimSlot(customerId);
        String refused = refusal(h);
        if (refused != null) {
            return refused(h, p, refused);
        }

        long start = System.nanoTime();
        try {
            TlsInfo info = prober.handshake(ehlo, h, p, true);
            log.info("[{}] Relay PQC check {}:{}: {}", customerId, h, p, info);
            return new Result(h, p, true, info.protocol(), info.cipherSuite(), info.namedGroup(), null,
                    millisSince(start));
        } catch (IOException | RuntimeException hybridFailure) {
            log.info("[{}] Relay PQC check {}:{}: hybrid handshake failed: {}", customerId, h, p,
                    hybridFailure.toString());
            // What does the host do instead? Also tells "no hybrid group" from "no TLS at all".
            try {
                TlsInfo fallback = prober.handshake(ehlo, h, p, false);
                return new Result(h, p, false, fallback.protocol(), fallback.cipherSuite(), fallback.namedGroup(),
                        "The server completed TLS (" + describe(fallback) + ") but not a hybrid post-quantum "
                                + "key exchange; with the switch on, every message would be deferred",
                        millisSince(start));
            } catch (IOException | RuntimeException e) {
                log.info("[{}] Relay PQC check {}:{}: TLS failed: {}", customerId, h, p, e.toString());
                return new Result(h, p, false, null, null, null, explain(e), millisSince(start));
            }
        }
    }

    private static Result refused(String host, int port, String why) {
        return new Result(host, port, false, null, null, null, why, 0);
    }

    private static String describe(TlsInfo info) {
        return info.protocol() + (info.namedGroup() != null ? " with " + info.namedGroup() : "");
    }

    /** A short reason for the customer; never the server's own text. */
    static String explain(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof UnknownHostException) return "The host name does not resolve";
            if (t instanceof SocketTimeoutException) return "The server did not answer in time";
            if (t instanceof ConnectException) return "Could not connect to the server on this port";
            if (t instanceof CertificateException) {
                return "The server's certificate is not trusted or does not name this host";
            }
            String m = t.getMessage() == null ? "" : t.getMessage();
            if (m.contains("STARTTLS required but not offered")) return "The server does not offer STARTTLS";
            if (m.contains("PKIX") || m.contains("No subject alternative") || m.contains("No name matching")) {
                return "The server's certificate is not trusted or does not name this host";
            }
            if (m.contains("after 220 STARTTLS")) return "The server sent data before the TLS handshake";
        }
        if (e instanceof SSLHandshakeException) return "The TLS handshake failed";
        var refused = REFUSED.matcher(String.valueOf(e.getMessage()));
        if (refused.matches()) {
            // Only the reply code and our own command: the server's text stays out of the API.
            return "The server answered " + refused.group(2)
                    + (refused.group(1).equals("upstream greeting") ? " when we connected" : " to " + refused.group(1));
        }
        if (String.valueOf(e.getMessage()).startsWith("Expected ")) {
            return "The server did not answer like an SMTP server";
        }
        return "The check failed (" + e.getClass().getSimpleName() + ")";
    }

    private void claimSlot(String customerId) {
        Instant now = clock.instant();
        Instant[] blockedUntil = new Instant[1];
        lastCheck.compute(customerId, (k, last) -> {
            if (last != null && now.isBefore(last.plus(minInterval))) {
                blockedUntil[0] = last.plus(minInterval);
                return last;
            }
            return now;
        });
        if (blockedUntil[0] != null) {
            throw new TooSoonException(Duration.between(now, blockedUntil[0]));
        }
    }

    /** @return why the host may not be contacted, or null */
    String refusal(String host) {
        if (allowPrivate) return null;
        InetAddress[] addresses;
        try {
            addresses = InetAddress.getAllByName(host);
        } catch (UnknownHostException e) {
            return "The host name does not resolve";
        }
        for (InetAddress a : addresses) {
            if (!com.smtpproxy.policy.WebhookAddressGuard.isPublic(a)) {
                return "The host resolves to a private or internal address; only relays on the internet can be checked";
            }
        }
        return null;
    }

    private static long millisSince(long startNanos) {
        return Duration.ofNanos(System.nanoTime() - startNanos).toMillis();
    }
}
