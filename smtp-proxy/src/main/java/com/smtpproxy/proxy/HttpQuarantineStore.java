package com.smtpproxy.proxy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.PolicyRule;
import com.smtpproxy.common.model.ScanResult;
import com.smtpproxy.policy.QuarantineStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * {@link QuarantineStore} that POSTs the raw message bytes to the quarantine-service
 * ingest endpoint ({@code POST /api/v1/quarantine/{customerId}}). The service persists
 * the bytes in S3 and the metadata in Postgres under the matching tenant schema.
 */
public class HttpQuarantineStore implements QuarantineStore {

    private static final Logger log = LoggerFactory.getLogger(HttpQuarantineStore.class);

    private final HttpClient httpClient;
    private final ObjectMapper mapper;
    private final String baseUrl;
    private final String apiKey;

    public HttpQuarantineStore(String baseUrl, String apiKey) {
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();
        this.mapper = new ObjectMapper();
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.apiKey = apiKey;
    }

    @Override
    public String store(EmailEnvelope envelope, Path dataFile, List<ScanResult> scanResults,
                        PolicyRule matchedRule, Duration retention) throws IOException {
        byte[] body = Files.readAllBytes(dataFile);

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("sender", envelope.sender());
        payload.put("recipients", envelope.recipients());
        // No "subject": quarantine-service reads it from the message's own headers.
        payload.put("matchedRule", matchedRule != null ? matchedRule.name() : null);
        payload.put("scanResultsJson", mapper.writeValueAsString(scanResults));
        payload.put("sizeBytes", envelope.sizeBytes());
        payload.put("rawMessageBase64", Base64.getEncoder().encodeToString(body));
        // null lets quarantine-service apply its own default (quarantine.retention.days)
        payload.put("retentionSeconds", retention != null ? retention.toSeconds() : null);
        payload.put("direction", envelope.direction() != null ? envelope.direction().name() : null);
        var tls = envelope.receivedTls();
        payload.put("tlsProtocol", tls != null ? tls.protocol() : null);
        payload.put("tlsCipherSuite", tls != null ? tls.cipherSuite() : null);
        payload.put("tlsNamedGroup", tls != null ? tls.namedGroup() : null);

        byte[] json = mapper.writeValueAsBytes(payload);

        URI ingestUri = URI.create(baseUrl + "/api/v1/quarantine/" + envelope.customerId());
        HttpRequest request = HttpRequest.newBuilder(ingestUri)
                .header("Content-Type", "application/json")
                .header("X-API-Key", apiKey)
                .timeout(Duration.ofSeconds(10))
                .POST(HttpRequest.BodyPublishers.ofByteArray(json))
                .build();

        HttpResponse<String> response;
        try {
            response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Quarantine ingest interrupted", e);
        }

        if (response.statusCode() != 201 && response.statusCode() != 200) {
            throw new IOException("Quarantine ingest failed: HTTP " + response.statusCode()
                    + " body=" + response.body());
        }

        String id = extractId(response.body());
        log.info("[{}] Quarantined via API id={} rule={} bytes={}",
                envelope.customerId(), id,
                matchedRule != null ? matchedRule.name() : "<none>", body.length);
        return id;
    }

    private String extractId(String responseBody) {
        try {
            Map<?, ?> parsed = mapper.readValue(responseBody, Map.class);
            Object id = parsed.get("id");
            return id != null ? id.toString() : "unknown";
        } catch (Exception e) {
            return "unknown";
        }
    }
}
