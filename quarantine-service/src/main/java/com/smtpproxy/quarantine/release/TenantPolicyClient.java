package com.smtpproxy.quarantine.release;

import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.policy.PolicyYamlLoader;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

/**
 * Reads a tenant's policy from the management API ({@code GET /api/v1/policies/{customerId}})
 * with the read-only policy-reader key. Used on release only, which is rare, so there is no
 * cache: every release sees the policy as it is now.
 */
public class TenantPolicyClient {

    /** What the API said about the tenant's policy. */
    public sealed interface Lookup {
        record Found(CustomerPolicy policy) implements Lookup {}
        /** The API has no policy for the tenant (404). */
        record NotFound() implements Lookup {}
    }

    private final String baseUrl;
    private final String apiKey;
    private final HttpClient http;

    /** @param baseUrl management API base, e.g. {@code http://management-api:8080} */
    public TenantPolicyClient(String baseUrl, String apiKey) {
        this.baseUrl = baseUrl.replaceAll("/+$", "");
        this.apiKey = apiKey;
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    }

    /**
     * @throws IOException when the API can't be reached, answers anything but 200/404, or the
     *                     policy doesn't parse
     */
    public Lookup fetch(String customerId) throws IOException {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(
                        baseUrl + "/api/v1/policies/" + URLEncoder.encode(customerId, StandardCharsets.UTF_8)))
                .timeout(Duration.ofSeconds(10))
                .GET();
        if (apiKey != null && !apiKey.isBlank()) b.header("X-API-Key", apiKey);
        HttpResponse<String> resp;
        try {
            resp = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("policy fetch interrupted", e);
        }
        return switch (resp.statusCode()) {
            case 200 -> new Lookup.Found(PolicyYamlLoader.parse(
                    resp.body(), resp.headers().firstValue("Content-Type").orElse(null)));
            case 404 -> new Lookup.NotFound();
            default -> throw new IOException("management API returned HTTP " + resp.statusCode()
                    + (resp.statusCode() == 401 || resp.statusCode() == 403
                            ? " (check QUARANTINE_POLICY_API_KEY)" : ""));
        };
    }
}
