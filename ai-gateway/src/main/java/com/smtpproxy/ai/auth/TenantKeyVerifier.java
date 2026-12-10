package com.smtpproxy.ai.auth;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Confirms that a tenant key is live and belongs to the tenant it is presented for, by asking
 * the management API ({@code GET /api/v1/customers/{id}/key-check} with that key). Only the
 * management API holds the key hashes, so revocation stays in one place.
 *
 * <p>Answers are cached under a hash of (tenant, key), never the key itself: a valid key for
 * {@link #POSITIVE_TTL}, so a revoked key stops working within a minute; a refused one for
 * {@link #NEGATIVE_TTL}, so a wrong key can't turn the gateway into a load generator against
 * the management API.
 */
public class TenantKeyVerifier {

    /** The management API couldn't give an answer; the caller's request can't be authenticated now. */
    public static class Unavailable extends Exception {
        Unavailable(String message, Throwable cause) { super(message, cause); }
    }

    static final Duration POSITIVE_TTL = Duration.ofSeconds(60);
    static final Duration NEGATIVE_TTL = Duration.ofSeconds(10);
    private static final int MAX_ENTRIES = 10_000;
    private static final String KEY_PREFIX = "smpk_";

    private record Entry(boolean valid, Instant expires) {}

    private final URI baseUrl;
    private final HttpClient http;
    private final Clock clock;
    private final Map<String, Entry> cache = new ConcurrentHashMap<>();

    public TenantKeyVerifier(String managementApiBaseUrl, HttpClient http, Clock clock) {
        if (managementApiBaseUrl == null || managementApiBaseUrl.isBlank()) {
            throw new IllegalStateException("ai.key-check-url (AI_KEY_CHECK_URL) must be set: "
                    + "the management API that verifies tenant keys");
        }
        this.baseUrl = URI.create(managementApiBaseUrl.replaceAll("/+$", "") + "/");
        this.http = http;
        this.clock = clock;
    }

    /** @param customerId already validated against {@code TenantIds} */
    public boolean verify(String customerId, String key) throws Unavailable {
        if (key == null || !key.startsWith(KEY_PREFIX)) return false;
        String cacheKey = sha256(customerId + "\n" + key);
        Instant now = clock.instant();
        Entry hit = cache.get(cacheKey);
        if (hit != null && hit.expires().isAfter(now)) return hit.valid();

        boolean valid = ask(customerId, key);
        if (cache.size() >= MAX_ENTRIES) cache.clear();
        cache.put(cacheKey, new Entry(valid, now.plus(valid ? POSITIVE_TTL : NEGATIVE_TTL)));
        return valid;
    }

    private boolean ask(String customerId, String key) throws Unavailable {
        HttpRequest req = HttpRequest.newBuilder(baseUrl.resolve("api/v1/customers/" + customerId + "/key-check"))
                .timeout(Duration.ofSeconds(5))
                .header("X-API-Key", key)
                .GET()
                .build();
        HttpResponse<Void> resp;
        try {
            resp = http.send(req, HttpResponse.BodyHandlers.discarding());
        } catch (IOException e) {
            throw new Unavailable("management API unreachable: " + e.getClass().getSimpleName(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new Unavailable("interrupted", e);
        }
        return switch (resp.statusCode()) {
            case 200, 204 -> true;
            case 401, 403, 404 -> false;
            default -> throw new Unavailable("management API answered HTTP " + resp.statusCode(), null);
        };
    }

    private static String sha256(String s) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
