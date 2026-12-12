package com.smtpproxy.policy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.ScanResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.apache.hc.client5.http.classic.methods.HttpPost;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.io.entity.StringEntity;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;

/**
 * Async webhook notifier. Posts a JSON event payload to the customer's configured URL on a
 * virtual thread. Failures are logged but never propagated to the caller — webhook delivery
 * is best-effort and must not block message processing.
 *
 * <p>The URL comes from the tenant's policy, so it goes through {@link WebhookAddressGuard}:
 * a URL whose host resolves to a loopback, private, link-local (cloud metadata) or otherwise
 * internal address is not called, redirects are not followed and nothing is retried.
 * {@code SMTP_WEBHOOK_ALLOW_PRIVATE_ADDRESSES=true} lifts the address check (development only).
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

    private static final Executor SENDERS = Executors.newVirtualThreadPerTaskExecutor();

    private final WebhookAddressGuard guard;
    private final CloseableHttpClient httpClient;

    /** Refuses internal addresses. */
    public WebhookNotifier() {
        this(false);
    }

    /** @param allowPrivateAddresses lift the address check; development only */
    public WebhookNotifier(boolean allowPrivateAddresses) {
        this.guard = new WebhookAddressGuard(allowPrivateAddresses);
        this.httpClient = guard.httpClient(Duration.ofSeconds(5), Duration.ofSeconds(10), 20);
    }

    public CompletableFuture<Void> notifyAsync(String url, EmailEnvelope envelope, PolicyDecision decision) {
        if (url == null || url.isBlank()) {
            log.debug("[{}] Webhook fire requested but URL is empty — skipping",
                    envelope.customerId());
            return CompletableFuture.completedFuture(null);
        }
        String customerId = envelope.customerId();
        URI uri;
        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException e) {
            log.warn("[{}] Webhook URL is not valid — skipping", customerId);
            return CompletableFuture.completedFuture(null);
        }
        String body;
        try {
            body = JSON.writeValueAsString(buildPayload(envelope, decision));
        } catch (Exception e) {
            log.warn("[{}] Failed to build webhook request: {}", customerId, e.getMessage());
            return CompletableFuture.completedFuture(null);
        }
        return CompletableFuture.runAsync(() -> send(customerId, uri, body, decision.webhookSecret()), SENDERS);
    }

    private void send(String customerId, URI uri, String body, String secret) {
        // Checks scheme, credentials and the address up front for a clear log line; the
        // client's resolver checks again on the address it actually connects to.
        String refused = guard.refusal(uri);
        if (refused != null) {
            log.warn("[{}] Webhook POST to {} not sent: {}", customerId, uri.getHost(), refused);
            return;
        }
        HttpPost post = new HttpPost(uri);
        post.setEntity(new StringEntity(body, ContentType.APPLICATION_JSON));
        if (secret != null) {
            String timestamp = Long.toString(Instant.now().getEpochSecond());
            post.setHeader(TIMESTAMP_HEADER, timestamp);
            post.setHeader(SIGNATURE_HEADER, sign(secret, timestamp, body));
        }
        try {
            int code = httpClient.execute(post, response -> response.getCode());
            if (code >= 300) {
                log.warn("[{}] Webhook POST to {} returned {}", customerId, uri.getHost(), code);
            } else {
                log.debug("[{}] Webhook POST to {} delivered ({})", customerId, uri.getHost(), code);
            }
        } catch (WebhookAddressGuard.RefusedAddressException e) {
            log.warn("[{}] Webhook POST to {} not sent: {}", customerId, uri.getHost(),
                    WebhookAddressGuard.PRIVATE_REFUSAL);
        } catch (Exception e) {
            log.warn("[{}] Webhook POST to {} failed: {}", customerId, uri.getHost(), e.toString());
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
            case ScanResult.Unscanned ignored -> m.put("verdict", "unscanned");
            case ScanResult.AiFinding ai -> {
                m.put("verdict", "ai");
                m.put("findings", ai.findings().stream().map(f -> {
                    Map<String, Object> fm = new LinkedHashMap<>();
                    fm.put("category", f.category().name());
                    fm.put("confidence", f.confidence());
                    fm.put("severity", f.severity() != null ? f.severity().name() : null);
                    fm.put("reason", f.reason());
                    return fm;
                }).toList());
            }
        }
        return m;
    }
}
