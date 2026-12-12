package com.smtpproxy.ai.budget;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.smtpproxy.ai.llm.LlmUsage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Enforces each tenant's monthly AI token budget (Phase 10e). The management API holds the meter
 * ({@code /api/v1/customers/{id}/ai-usage}); the gateway reads it with the tenant's own key before
 * a model call and reports each call's tokens after it.
 *
 * <ul>
 *   <li>The status is cached for {@link #FRESH} and each report's answer replaces it, so a busy
 *       tenant costs about one extra request per call (the report) and no wait before one.</li>
 *   <li>Tokens are added to the cached status as soon as a call returns, so concurrent calls see
 *       each other's use before the report comes back. A budget can still be overrun by the calls
 *       already in flight when it runs out.</li>
 *   <li>When the management API can't be reached, a cached status up to {@link #STALE} old is
 *       used; with none, the call is allowed and logged. The key check (which fails closed) bounds
 *       how long that lasts.</li>
 * </ul>
 */
public class BudgetGuard {

    private static final Logger log = LoggerFactory.getLogger(BudgetGuard.class);
    private static final ObjectMapper JSON = new ObjectMapper();
    static final Duration FRESH = Duration.ofSeconds(30);
    static final Duration STALE = Duration.ofMinutes(10);
    private static final int MAX_ENTRIES = 10_000;

    /** The tenant may not call a model now; {@code code} is the API error. */
    public static class Refused extends RuntimeException {
        private final String code;

        Refused(String code, String message) {
            super(message);
            this.code = code;
        }

        /** {@code NO_AI_ADDON} or {@code BUDGET_EXHAUSTED}. */
        public String code() { return code; }
    }

    private record Status(Long monthlyTokens, long usedTokens, Instant fetched) {
        Status plus(long tokens) {
            return new Status(monthlyTokens, usedTokens + tokens, fetched);
        }
    }

    private final URI base;
    private final HttpClient http;
    private final Clock clock;
    private final Map<String, Status> cache = new ConcurrentHashMap<>();

    public BudgetGuard(String managementApiBaseUrl, HttpClient http, Clock clock) {
        this.base = URI.create(managementApiBaseUrl.replaceAll("/+$", "") + "/");
        this.http = http;
        this.clock = clock;
    }

    /** @throws Refused when the tenant has no add-on or has used this month's budget */
    public void check(String tenant, String key) {
        Status s = cache.get(tenant);
        Instant now = clock.instant();
        if (s == null || s.fetched().plus(FRESH).isBefore(now)) {
            Status fetched = fetch(tenant, key);
            if (fetched != null) {
                s = fetched;
                put(tenant, s);
            } else if (s != null && s.fetched().plus(STALE).isBefore(now)) {
                s = null;
            }
        }
        if (s == null) {
            log.warn("ai budget unknown tenant={}: management API unavailable, call allowed", tenant);
            return;
        }
        if (s.monthlyTokens() == null) {
            throw new Refused("NO_AI_ADDON", "the tenant has no AI add-on");
        }
        if (s.usedTokens() >= s.monthlyTokens()) {
            throw new Refused("BUDGET_EXHAUSTED", "this month's AI budget is used up");
        }
    }

    /** Adds a call's tokens locally now and reports them to the management API in the background. */
    public void record(String tenant, String key, LlmUsage usage) {
        long tokens = usage.inputTokens() + usage.outputTokens();
        cache.computeIfPresent(tenant, (t, s) -> s.plus(tokens));
        String body = "{\"inputTokens\":" + usage.inputTokens() + ",\"outputTokens\":" + usage.outputTokens() + "}";
        Thread.ofVirtual().name("ai-usage-report").start(() -> {
            try {
                HttpResponse<String> r = http.send(request(tenant, key)
                        .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8))
                        .header("Content-Type", "application/json").build(),
                        HttpResponse.BodyHandlers.ofString());
                if (r.statusCode() == 200) {
                    put(tenant, parse(r.body()));
                } else {
                    log.warn("ai usage report tenant={} not recorded: HTTP {} ({} tokens)", tenant, r.statusCode(),
                            tokens);
                }
            } catch (IOException | InterruptedException e) {
                if (e instanceof InterruptedException) Thread.currentThread().interrupt();
                log.warn("ai usage report tenant={} not recorded: {} ({} tokens)", tenant, e.getClass().getSimpleName(),
                        tokens);
            }
        });
    }

    private Status fetch(String tenant, String key) {
        try {
            HttpResponse<String> r = http.send(request(tenant, key).GET().build(), HttpResponse.BodyHandlers.ofString());
            if (r.statusCode() == 200) return parse(r.body());
            log.warn("ai budget tenant={}: management API answered HTTP {}", tenant, r.statusCode());
        } catch (IOException e) {
            log.warn("ai budget tenant={}: management API unreachable: {}", tenant, e.getClass().getSimpleName());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return null;
    }

    private HttpRequest.Builder request(String tenant, String key) {
        return HttpRequest.newBuilder(base.resolve("api/v1/customers/" + tenant + "/ai-usage"))
                .timeout(Duration.ofSeconds(3))
                .header("X-API-Key", key);
    }

    private Status parse(String body) throws IOException {
        JsonNode j = JSON.readTree(body);
        JsonNode budget = j.path("monthlyTokens");
        return new Status(budget.isNumber() ? budget.asLong() : null, j.path("usedTokens").asLong(), clock.instant());
    }

    private void put(String tenant, Status s) {
        if (cache.size() >= MAX_ENTRIES && !cache.containsKey(tenant)) cache.clear();
        cache.put(tenant, s);
    }
}
