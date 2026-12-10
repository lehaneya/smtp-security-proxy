package com.smtpproxy.proxy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Polls the management API for the tenant's SMTP AUTH users
 * ({@code GET /api/v1/customers/{id}/smtp-users/credentials}: usernames and bcrypt hashes) and
 * swaps them into the {@link SmtpAuthenticator}. Uses an ETag conditional GET like the policy
 * refresh, so an unchanged list costs a 304.
 *
 * <p>A failed poll keeps the last good list. Until the first list loads, AUTH answers
 * {@code 454} (temporary) so clients retry instead of treating it as a bad password.
 */
public class SmtpUserRefreshService {

    private static final Logger log = LoggerFactory.getLogger(SmtpUserRefreshService.class);
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String POLICIES_PATH = "/api/v1/policies/";

    private final SmtpAuthenticator authenticator;
    private final URI url;
    private final String apiKey;
    private final Duration interval;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "smtp-user-refresh");
        t.setDaemon(true);
        return t;
    });

    private volatile String lastEtag;
    private volatile int lastWarnedStatus;

    public SmtpUserRefreshService(SmtpAuthenticator authenticator, URI url, String apiKey, Duration interval) {
        this.authenticator = authenticator;
        this.url = url;
        this.apiKey = apiKey;
        this.interval = interval;
    }

    /**
     * The users URL for a policy URL of the form {@code <base>/api/v1/policies/<customerId>},
     * or {@code null} when the policy URL has another shape.
     */
    public static URI usersUrlFor(String policyApiUrl) {
        if (policyApiUrl == null) return null;
        int i = policyApiUrl.indexOf(POLICIES_PATH);
        if (i < 0) return null;
        String base = policyApiUrl.substring(0, i);
        String customerId = policyApiUrl.substring(i + POLICIES_PATH.length()).replaceAll("/+$", "");
        if (customerId.isEmpty() || customerId.contains("/")) return null;
        return URI.create(base + "/api/v1/customers/" + customerId + "/smtp-users/credentials");
    }

    public void start() {
        long s = interval.toSeconds();
        scheduler.scheduleWithFixedDelay(this::refreshSafe, s, s, TimeUnit.SECONDS);
    }

    public void stop() {
        scheduler.shutdownNow();
    }

    public void refreshNow() {
        refreshSafe();
    }

    private void refreshSafe() {
        try {
            refresh();
        } catch (Exception e) {
            log.warn("SMTP user refresh failed: {}{}", e.getMessage(),
                    authenticator.apiUsersLoaded() ? "; keeping the current users" : "");
        }
    }

    void refresh() throws IOException, InterruptedException {
        HttpRequest.Builder b = HttpRequest.newBuilder(url).timeout(Duration.ofSeconds(10)).GET();
        if (apiKey != null && !apiKey.isBlank()) b.header("X-API-Key", apiKey);
        if (lastEtag != null) b.header("If-None-Match", lastEtag);
        HttpResponse<String> resp = http.send(b.build(), HttpResponse.BodyHandlers.ofString());

        int status = resp.statusCode();
        if (status == 304) {
            lastWarnedStatus = 0;
            return;
        }
        if (status != 200) {
            if (status != lastWarnedStatus) {
                log.warn("SMTP user API returned {}{}", status,
                        authenticator.apiUsersLoaded() ? "; keeping the current users" : "");
                lastWarnedStatus = status;
            }
            return;
        }
        lastWarnedStatus = 0;

        Map<String, String> users = parse(resp.body());
        boolean first = !authenticator.apiUsersLoaded();
        authenticator.updateApiUsers(users);
        resp.headers().firstValue("ETag").ifPresent(et -> lastEtag = et);
        if (first) {
            log.info("SMTP users loaded from API: {} user(s)", users.size());
        } else {
            log.info("SMTP users refreshed from API: {} user(s)", users.size());
        }
    }

    /** {@code [{"username": "...", "passwordHash": "$2a$..."}]} → username → hash. */
    static Map<String, String> parse(String body) throws IOException {
        JsonNode arr = JSON.readTree(body);
        if (arr == null || !arr.isArray()) throw new IOException("expected a JSON array of users");
        Map<String, String> users = new LinkedHashMap<>();
        for (JsonNode u : arr) {
            String name = u.path("username").asText("");
            String hash = u.path("passwordHash").asText("");
            if (!name.isEmpty() && !hash.isEmpty()) users.put(name, hash);
        }
        return users;
    }
}
