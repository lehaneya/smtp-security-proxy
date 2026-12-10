package com.smtpproxy.management.policy;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.smtpproxy.policy.WebhookNotifier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Sends one signed sample payload to a tenant's webhook (Phase 9c "test send"), so a customer
 * can check their receiver and its signature check before a real alert depends on it.
 *
 * <p>The request is built like a real alert (same headers, same signing as
 * {@link WebhookNotifier}) with {@code "test": true} in the body. Only the receiver's status
 * code comes back, never its body.
 *
 * <p>This makes the API connect to a URL the customer chose, from inside the cluster, so:
 * <ul>
 *   <li>a URL whose host resolves to a loopback, private, link-local (cloud metadata),
 *       shared-address or otherwise internal address is refused unless
 *       {@code management.webhook-test.allow-private-addresses} is on (development only);</li>
 *   <li>redirects are not followed, timeouts are short, and each tenant may test once per
 *       {@code management.webhook-test.min-interval}.</li>
 * </ul>
 * The address check and the connection resolve the name separately, so a DNS answer that
 * changes in between (rebinding) is not caught here; the network policy around the API is the
 * backstop.
 */
@Service
public class WebhookTester {

    private static final Logger log = LoggerFactory.getLogger(WebhookTester.class);
    private static final ObjectMapper JSON = new ObjectMapper();

    /**
     * @param delivered  the receiver answered 2xx
     * @param statusCode the receiver's HTTP status, or null when no response came back
     * @param error      why it wasn't delivered, or null
     * @param signed     whether the request carried {@code X-SmtpProxy-Signature}
     */
    public record Result(String url, boolean delivered, Integer statusCode, String error, boolean signed,
                         long durationMs) {}

    /** The tenant tested less than {@code min-interval} ago. */
    public static class TooSoonException extends RuntimeException {
        private final Duration retryAfter;
        TooSoonException(Duration retryAfter) {
            super("Wait " + Math.max(1, retryAfter.toSeconds()) + "s before testing the webhook again");
            this.retryAfter = retryAfter;
        }
        public Duration retryAfter() { return retryAfter; }
    }

    private final HttpClient http;
    private final boolean allowPrivate;
    private final Duration minInterval;
    private final Duration timeout;
    private final Clock clock;
    private final Map<String, Instant> lastTest = new ConcurrentHashMap<>();

    @Autowired
    public WebhookTester(@Value("${management.webhook-test.allow-private-addresses:false}") boolean allowPrivate,
                         @Value("${management.webhook-test.min-interval:PT5S}") Duration minInterval) {
        this(HttpClient.newBuilder()
                        .connectTimeout(Duration.ofSeconds(5))
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .build(),
                allowPrivate, minInterval, Duration.ofSeconds(10), Clock.systemUTC());
    }

    WebhookTester(HttpClient http, boolean allowPrivate, Duration minInterval, Duration timeout, Clock clock) {
        this.http = http;
        this.allowPrivate = allowPrivate;
        this.minInterval = minInterval;
        this.timeout = timeout;
        this.clock = clock;
    }

    /**
     * Sends the sample payload to {@code url}.
     *
     * @param secret the policy's {@code webhook.secret}, or null to send unsigned
     * @throws TooSoonException when this tenant tested less than {@code min-interval} ago
     */
    public Result test(String customerId, String url, String secret) {
        claimSlot(customerId);
        long start = System.nanoTime();
        URI uri;
        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException e) {
            return new Result(url, false, null, "Not a valid URL", secret != null, 0);
        }
        String refused = refusal(uri);
        if (refused != null) {
            return new Result(url, false, null, refused, secret != null, 0);
        }
        String body = samplePayload(customerId);
        HttpRequest.Builder req = HttpRequest.newBuilder(uri)
                .timeout(timeout)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
        if (secret != null) {
            String timestamp = Long.toString(clock.instant().getEpochSecond());
            req.header(WebhookNotifier.TIMESTAMP_HEADER, timestamp)
                    .header(WebhookNotifier.SIGNATURE_HEADER, WebhookNotifier.sign(secret, timestamp, body));
        }
        try {
            HttpResponse<Void> resp = http.send(req.build(), HttpResponse.BodyHandlers.discarding());
            int code = resp.statusCode();
            boolean ok = code >= 200 && code < 300;
            String error = ok ? null : code >= 300 && code < 400
                    ? "The receiver redirected (HTTP " + code + "); redirects are not followed, use the final URL"
                    : "The receiver answered HTTP " + code;
            log.info("[{}] Webhook test to {} answered {}", customerId, uri.getHost(), code);
            return new Result(url, ok, code, error, secret != null, millisSince(start));
        } catch (HttpTimeoutException e) {
            return new Result(url, false, null, "Timed out after " + timeout.toSeconds() + "s", secret != null,
                    millisSince(start));
        } catch (IOException e) {
            log.info("[{}] Webhook test to {} failed: {}", customerId, uri.getHost(), e.toString());
            return new Result(url, false, null, "Could not connect: " + e.getClass().getSimpleName(),
                    secret != null, millisSince(start));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Result(url, false, null, "Interrupted", secret != null, millisSince(start));
        }
    }

    private void claimSlot(String customerId) {
        Instant now = clock.instant();
        Instant[] blockedUntil = new Instant[1];
        lastTest.compute(customerId, (k, last) -> {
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

    /** @return why the URL may not be called, or null */
    String refusal(URI uri) {
        String scheme = uri.getScheme();
        if (scheme == null || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))) {
            return "Only http and https URLs can be tested";
        }
        if (uri.getHost() == null) {
            return "The URL has no host";
        }
        if (uri.getRawUserInfo() != null) {
            return "Credentials in the URL are not supported";
        }
        if (allowPrivate) return null;
        InetAddress[] addresses;
        try {
            addresses = InetAddress.getAllByName(uri.getHost());
        } catch (UnknownHostException e) {
            return "The host name does not resolve";
        }
        for (InetAddress a : addresses) {
            if (!isPublic(a)) {
                return "The host resolves to a private or internal address; webhooks must be reachable on the internet";
            }
        }
        return null;
    }

    /** False for loopback, private, link-local, shared (CGNAT), multicast, unspecified and similar. */
    static boolean isPublic(InetAddress a) {
        if (a.isAnyLocalAddress() || a.isLoopbackAddress() || a.isLinkLocalAddress()
                || a.isSiteLocalAddress() || a.isMulticastAddress()) {
            return false;
        }
        byte[] b = a.getAddress();
        if (a instanceof Inet4Address) {
            int o0 = b[0] & 0xff, o1 = b[1] & 0xff;
            if (o0 == 0) return false;                                   // 0.0.0.0/8
            if (o0 == 100 && o1 >= 64 && o1 < 128) return false;         // 100.64.0.0/10 shared
            if (o0 == 192 && o1 == 0 && (b[2] & 0xff) == 0) return false; // 192.0.0.0/24 protocol
            if (o0 == 198 && (o1 == 18 || o1 == 19)) return false;       // 198.18.0.0/15 benchmarking
            if (o0 >= 240) return false;                                 // reserved, broadcast
            return true;
        }
        if (a instanceof Inet6Address) {
            if ((b[0] & 0xfe) == 0xfc) return false;                     // fc00::/7 unique local
            // IPv4-mapped (::ffff:a.b.c.d) or NAT64 (64:ff9b::/96): judge the embedded IPv4 address.
            boolean mapped = isZero(b, 0, 10) && (b[10] & 0xff) == 0xff && (b[11] & 0xff) == 0xff;
            boolean nat64 = (b[0] & 0xff) == 0x00 && (b[1] & 0xff) == 0x64 && (b[2] & 0xff) == 0xff
                    && (b[3] & 0xff) == 0x9b && isZero(b, 4, 12);
            if (mapped || nat64) {
                try {
                    return isPublic(InetAddress.getByAddress(new byte[]{b[12], b[13], b[14], b[15]}));
                } catch (UnknownHostException e) {
                    return false;
                }
            }
            return true;
        }
        return false;
    }

    private static boolean isZero(byte[] b, int from, int to) {
        for (int i = from; i < to; i++) if (b[i] != 0) return false;
        return true;
    }

    /** Shaped like a real alert, so the receiver's parsing is exercised too. */
    static String samplePayload(String customerId) {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("test", true);
        p.put("customerId", customerId);
        p.put("messageId", "test-" + UUID.randomUUID());
        p.put("sender", "webhook-test@example.invalid");
        p.put("recipients", List.of("someone@example.invalid"));
        p.put("sizeBytes", 0);
        p.put("receivedAt", Instant.now().toString());
        p.put("action", "WEBHOOK_ALERT");
        p.put("matchedRule", "webhook-test");
        p.put("scanResults", List.of(Map.of("engine", "test", "verdict", "clean")));
        try {
            return JSON.writeValueAsString(p);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    private static long millisSince(long startNanos) {
        return Duration.ofNanos(System.nanoTime() - startNanos).toMillis();
    }
}
