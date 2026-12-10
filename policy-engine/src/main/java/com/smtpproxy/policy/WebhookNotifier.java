package com.smtpproxy.policy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.ScanResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;

/**
 * Async webhook notifier. Posts a JSON event payload to the customer's configured URL
 * using the JDK {@link HttpClient}. Failures are logged but never propagated to the
 * caller — webhook delivery is best-effort and must not block message processing.
 *
 * <p>When the policy's {@code webhook.secret} is set, each request is signed:
 * <pre>
 * X-SmtpProxy-Timestamp: &lt;unix seconds&gt;
 * X-SmtpProxy-Signature: sha256=&lt;hex HMAC-SHA256(secret, timestamp + "." + body)&gt;
 * </pre>
 * The receiver recomputes the HMAC over the raw body, compares in constant time, and should
 * reject timestamps more than a few minutes old to stop replays.
 */
public class WebhookNotifier {

    private static final Logger log = LoggerFactory.getLogger(WebhookNotifier.class);

    private static final ObjectMapper JSON = JsonMapper.builder()
            .addModule(new JavaTimeModule())
            .build();

    public static final String SIGNATURE_HEADER = "X-SmtpProxy-Signature";
    public static final String TIMESTAMP_HEADER = "X-SmtpProxy-Timestamp";

    private final HttpClient httpClient;
    private final Duration timeout;

    public WebhookNotifier() {
        this(HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build(),
                Duration.ofSeconds(10));
    }

    public WebhookNotifier(HttpClient httpClient, Duration timeout) {
        this.httpClient = httpClient;
        this.timeout = timeout;
    }

    public CompletableFuture<Void> notifyAsync(String url, EmailEnvelope envelope, PolicyDecision decision) {
        if (url == null || url.isBlank()) {
            log.debug("[{}] Webhook fire requested but URL is empty — skipping",
                    envelope.customerId());
            return CompletableFuture.completedFuture(null);
        }
        try {
            String body = JSON.writeValueAsString(buildPayload(envelope, decision));
            HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url))
                    .timeout(timeout)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
            if (decision.webhookSecret() != null) {
                String timestamp = Long.toString(Instant.now().getEpochSecond());
                builder.header(TIMESTAMP_HEADER, timestamp)
                        .header(SIGNATURE_HEADER, sign(decision.webhookSecret(), timestamp, body));
            }
            HttpRequest req = builder.build();
            return httpClient.sendAsync(req, HttpResponse.BodyHandlers.discarding())
                    .handle((resp, err) -> {
                        if (err != null) {
                            log.warn("[{}] Webhook POST to {} failed: {}",
                                    envelope.customerId(), url, err.getMessage());
                        } else if (resp.statusCode() >= 300) {
                            log.warn("[{}] Webhook POST to {} returned {}",
                                    envelope.customerId(), url, resp.statusCode());
                        } else {
                            log.debug("[{}] Webhook POST to {} delivered ({})",
                                    envelope.customerId(), url, resp.statusCode());
                        }
                        return null;
                    });
        } catch (Exception e) {
            log.warn("[{}] Failed to build webhook request: {}",
                    envelope.customerId(), e.getMessage());
            return CompletableFuture.completedFuture(null);
        }
    }

    /** {@code sha256=<hex HMAC-SHA256(secret, timestamp + "." + body)>}. */
    public static String sign(String secret, String timestamp, String body) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            mac.update(timestamp.getBytes(StandardCharsets.UTF_8));
            mac.update((byte) '.');
            return "sha256=" + HexFormat.of().formatHex(mac.doFinal(body.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }

    private static Map<String, Object> buildPayload(EmailEnvelope envelope, PolicyDecision decision) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("customerId", envelope.customerId());
        payload.put("messageId", envelope.messageId());
        payload.put("sender", envelope.sender());
        payload.put("recipients", envelope.recipients());
        payload.put("sizeBytes", envelope.sizeBytes());
        payload.put("receivedAt", envelope.receivedAt().toString());
        payload.put("action", decision.action().name());
        if (decision.matchedRule() != null) {
            payload.put("matchedRule", decision.matchedRule().name());
        }
        payload.put("scanResults", decision.scanResults().stream()
                .map(WebhookNotifier::summarize).toList());
        return payload;
    }

    private static Map<String, Object> summarize(ScanResult r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("engine", r.engineName());
        switch (r) {
            case ScanResult.Clean ignored -> m.put("verdict", "clean");
            case ScanResult.MalwareFound mf -> {
                m.put("verdict", "malware");
                m.put("signature", mf.signature());
            }
            case ScanResult.PiiDetected pii -> {
                m.put("verdict", "pii");
                m.put("entities", pii.entityTypes());
                m.put("confidence", pii.maxConfidence());
            }
            case ScanResult.BlockedMimeType bm -> {
                m.put("verdict", "blocked_mime_type");
                m.put("mimeType", bm.mimeType());
            }
            case ScanResult.SuspiciousContent sc -> {
                m.put("verdict", "suspicious");
                m.put("reason", sc.reason());
            }
            case ScanResult.EngineFailed ignored -> m.put("verdict", "unscanned");
        }
        return m;
    }
}
