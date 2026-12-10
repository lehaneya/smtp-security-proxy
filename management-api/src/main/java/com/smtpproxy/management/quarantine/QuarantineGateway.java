package com.smtpproxy.management.quarantine;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;

/**
 * Forwards a portal request to quarantine-service with the quarantine service key (Phase 9d), so
 * the browser never holds that key.
 *
 * <p>The path is built by the caller from validated parts; the query string is passed on
 * unchanged, so paging, sorting and filters mean exactly what quarantine-service says they mean.
 * The answer comes back as-is: status, body and {@code Content-Type} (including its
 * {@code application/problem+json} errors and its page object), plus {@code Retry-After}. Every
 * answer is {@code Cache-Control: no-store}, as it holds mail metadata.
 *
 * <p>Except: quarantine-service refusing <em>our</em> key (401/403) is a 502, because the caller
 * did nothing wrong; quarantine-service unreachable is a 502, too slow a 504, and no URL
 * configured a 503.
 */
@Component
public class QuarantineGateway {

    private static final Logger log = LoggerFactory.getLogger(QuarantineGateway.class);

    private final HttpClient http;
    private final URI baseUrl;      // null: not configured
    private final String apiKey;
    private final Duration timeout;

    @Autowired
    public QuarantineGateway(@Value("${quarantine.admin.url:}") String baseUrl,
                             @Value("${quarantine.admin.apiKey:}") String apiKey,
                             @Value("${quarantine.pass-through.timeout:PT2M}") Duration timeout) {
        this(HttpClient.newBuilder()
                        .connectTimeout(Duration.ofSeconds(5))
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .build(),
                baseUrl, apiKey, timeout);
    }

    QuarantineGateway(HttpClient http, String baseUrl, String apiKey, Duration timeout) {
        this.http = http;
        this.baseUrl = baseUrl == null || baseUrl.isBlank()
                ? null : URI.create(baseUrl.endsWith("/") ? baseUrl : baseUrl + "/");
        this.apiKey = apiKey;
        this.timeout = timeout;
    }

    /**
     * @param method   GET, POST or DELETE
     * @param path     path below quarantine-service's root, without a leading slash, made only of
     *                 validated parts (e.g. {@code api/v1/quarantine/acme/<uuid>/release})
     * @param rawQuery the caller's query string, still encoded, or null
     * @param json     a JSON request body, or null for none
     */
    public ResponseEntity<byte[]> forward(String method, String path, String rawQuery, byte[] json) {
        if (baseUrl == null) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                    "The quarantine service is not configured");
        }
        URI uri;
        try {
            uri = baseUrl.resolve(path + (rawQuery == null || rawQuery.isEmpty() ? "" : "?" + rawQuery));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Malformed query string");
        }
        HttpRequest.Builder req = HttpRequest.newBuilder(uri)
                .timeout(timeout)
                .header("X-API-Key", apiKey)
                .header(HttpHeaders.ACCEPT, "application/json, application/problem+json");
        if (json != null) {
            req.header(HttpHeaders.CONTENT_TYPE, "application/json")
                    .method(method, HttpRequest.BodyPublishers.ofByteArray(json));
        } else {
            req.method(method, HttpRequest.BodyPublishers.noBody());
        }

        HttpResponse<byte[]> res;
        try {
            res = http.send(req.build(), HttpResponse.BodyHandlers.ofByteArray());
        } catch (HttpTimeoutException e) {
            log.warn("quarantine-service timed out: {} {}", method, path);
            throw new ResponseStatusException(HttpStatus.GATEWAY_TIMEOUT, "The quarantine service did not answer in time");
        } catch (IOException e) {
            log.warn("quarantine-service unreachable: {} {}: {}", method, path, e.toString());
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "The quarantine service is unreachable");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Interrupted");
        }

        int status = res.statusCode();
        if (status == 401 || status == 403) {
            log.error("quarantine-service refused the management API's key ({}) on {} {}; check QUARANTINE_API_KEY",
                    status, method, path);
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "The quarantine service refused the request");
        }

        ResponseEntity.BodyBuilder out = ResponseEntity.status(status).cacheControl(CacheControl.noStore());
        res.headers().firstValue(HttpHeaders.CONTENT_TYPE).ifPresent(ct -> out.header(HttpHeaders.CONTENT_TYPE, ct));
        res.headers().firstValue(HttpHeaders.RETRY_AFTER).ifPresent(ra -> out.header(HttpHeaders.RETRY_AFTER, ra));
        byte[] body = res.body();
        return body == null || body.length == 0 ? out.build() : out.body(body);
    }
}
