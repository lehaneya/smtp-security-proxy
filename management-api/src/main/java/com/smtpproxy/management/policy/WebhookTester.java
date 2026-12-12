package com.smtpproxy.management.policy;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.smtpproxy.policy.WebhookAddressGuard;
import com.smtpproxy.policy.WebhookNotifier;
import org.apache.hc.client5.http.classic.methods.HttpPost;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.io.entity.StringEntity;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.net.URI;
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
 *       {@code management.webhook-test.allow-private-addresses} is on (development only). The
 *       check runs in the client's resolver on the addresses it then connects to
 *       ({@link WebhookAddressGuard}), so DNS rebinding is refused too;</li>
 *   <li>redirects are not followed, timeouts are short, and each tenant may test once per
 *       {@code management.webhook-test.min-interval}.</li>
 * </ul>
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

    private final WebhookAddressGuard guard;
    private final CloseableHttpClient http;
    private final Duration minInterval;
    private final Duration timeout;
    private final Clock clock;
    private final Map<String, Instant> lastTest = new ConcurrentHashMap<>();

    @Autowired
    public WebhookTester(@Value("${management.webhook-test.allow-private-addresses:false}") boolean allowPrivate,
                         @Value("${management.webhook-test.min-interval:PT5S}") Duration minInterval) {
        this(allowPrivate, minInterval, Duration.ofSeconds(10), Clock.systemUTC());
    }

    WebhookTester(boolean allowPrivate, Duration minInterval, Duration timeout, Clock clock) {
        this.guard = new WebhookAddressGuard(allowPrivate);
        this.http = guard.httpClient(Duration.ofSeconds(5), timeout, 10);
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
        return send(customerId, url, secret, samplePayload(customerId), "Webhook test");
    }

    /**
     * Sends a real event from the management API (the AI budget alerts, 10e), with the same
     * address checks, signing and timeouts as a test, but no per-tenant interval.
     */
    public Result deliver(String customerId, String url, String secret, String body) {
        return send(customerId, url, secret, body, "Webhook");
    }

    private Result send(String customerId, String url, String secret, String body, String what) {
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
        HttpPost post = new HttpPost(uri);
        post.setEntity(new StringEntity(body, ContentType.APPLICATION_JSON));
        if (secret != null) {
            String timestamp = Long.toString(clock.instant().getEpochSecond());
            post.setHeader(WebhookNotifier.TIMESTAMP_HEADER, timestamp);
            post.setHeader(WebhookNotifier.SIGNATURE_HEADER, WebhookNotifier.sign(secret, timestamp, body));
        }
        try {
            int code = http.execute(post, response -> response.getCode());
            boolean ok = code >= 200 && code < 300;
            String error = ok ? null : code >= 300 && code < 400
                    ? "The receiver redirected (HTTP " + code + "); redirects are not followed, use the final URL"
                    : "The receiver answered HTTP " + code;
            log.info("[{}] {} to {} answered {}", customerId, what, uri.getHost(), code);
            return new Result(url, ok, code, error, secret != null, millisSince(start));
        } catch (WebhookAddressGuard.RefusedAddressException e) {
            // The name resolved to a public address for the check and an internal one now.
            log.warn("[{}] {} to {} refused at connect: {}", customerId, what, uri.getHost(), e.getMessage());
            return new Result(url, false, null, WebhookAddressGuard.PRIVATE_REFUSAL, secret != null,
                    millisSince(start));
        } catch (SocketTimeoutException e) {
            return new Result(url, false, null, "Timed out after " + timeout.toSeconds() + "s", secret != null,
                    millisSince(start));
        } catch (IOException e) {
            log.info("[{}] {} to {} failed: {}", customerId, what, uri.getHost(), e.toString());
            return new Result(url, false, null, "Could not connect: " + e.getClass().getSimpleName(),
                    secret != null, millisSince(start));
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
        return guard.refusal(uri);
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
