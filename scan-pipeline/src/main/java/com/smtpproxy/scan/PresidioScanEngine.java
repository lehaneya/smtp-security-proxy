package com.smtpproxy.scan;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.smtpproxy.common.engine.ScanEngine;
import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.ScanRequest;
import com.smtpproxy.common.model.ScanResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.regex.Pattern;

/**
 * Scan engine that sends message text to the Presidio Analyzer REST API for PII detection.
 *
 * <p>Presidio Analyzer endpoint: {@code POST /analyze} with a JSON body containing the
 * text to analyze and the language. Returns a JSON array of recognized entities with
 * entity type, start/end positions, and confidence score.
 *
 * <p>When the request carries the customer's {@code scanning.presidio} settings, a non-empty
 * {@code entities} list is sent as Presidio's {@code entities} filter and a positive
 * {@code confidenceThreshold} as {@code score_threshold}. The same filter is applied to the
 * response (and to the local US_SSN fallback), so an analyzer that ignores either field
 * still yields only what the policy asked for.
 *
 * <p>Uses the JDK {@link HttpClient} — no external HTTP library needed.
 *
 * <p>Thread-safe: {@link HttpClient} and {@link ObjectMapper} are both thread-safe.
 */
public class PresidioScanEngine implements ScanEngine {

    private static final Logger log = LoggerFactory.getLogger(PresidioScanEngine.class);
    private static final String ENGINE_NAME = "presidio";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Pattern US_SSN_PATTERN = Pattern.compile(
            "\\b(?!000|666|9\\d\\d)\\d{3}-(?!00)\\d{2}-(?!0000)\\d{4}\\b");

    private final URI analyzerUrl;
    private final HttpClient httpClient;
    private final ExecutorService executor;

    /**
     * @param analyzerBaseUrl Presidio Analyzer base URL (e.g. "http://presidio-analyzer:5001")
     * @param executor        virtual thread executor for async scan
     */
    public PresidioScanEngine(String analyzerBaseUrl, ExecutorService executor) {
        this.analyzerUrl = URI.create(analyzerBaseUrl.replaceAll("/+$", "") + "/analyze");
        this.httpClient = HttpClient.newBuilder().build();
        this.executor = executor;
    }

    @Override
    public String engineName() {
        return ENGINE_NAME;
    }

    @Override
    public CompletableFuture<ScanResult> scan(ScanRequest request) {
        return CompletableFuture.supplyAsync(() -> doScan(request), executor);
    }

    private ScanResult doScan(ScanRequest request) {
        try {
            String text = readMessageText(request);
            if (text.isBlank()) {
                return new ScanResult.Clean(ENGINE_NAME);
            }

            Filter filter = Filter.from(request.scanning());
            String requestBody = MAPPER.writeValueAsString(new AnalyzeRequest(
                    text, "en", filter.entities().isEmpty() ? null : filter.entities(),
                    filter.scoreThreshold() > 0 ? filter.scoreThreshold() : null));

            HttpRequest httpReq = HttpRequest.newBuilder()
                    .uri(analyzerUrl)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(requestBody))
                    .build();

            HttpResponse<String> resp = httpClient.send(httpReq, HttpResponse.BodyHandlers.ofString());

            if (resp.statusCode() != 200) {
                log.error("[{}] Presidio returned HTTP {}: {}",
                        request.envelope().customerId(), resp.statusCode(), resp.body());
                return new ScanResult.EngineFailed(ENGINE_NAME,
                        "Presidio API error: HTTP " + resp.statusCode());
            }

            return parseResponse(request, resp.body(), text, filter);
        } catch (Exception e) {
            log.error("[{}] Presidio scan failed: {}", request.envelope().customerId(), e.getMessage());
            return new ScanResult.EngineFailed(ENGINE_NAME, "Scan engine error: " + e.getMessage());
        }
    }

    private ScanResult parseResponse(ScanRequest request, String responseBody, String text,
                                     Filter filter) throws Exception {
        JsonNode results = MAPPER.readTree(responseBody);

        List<String> entityTypes = new ArrayList<>();
        double maxConfidence = 0.0;

        if (results.isArray()) {
            for (JsonNode entity : results) {
                String type = entity.path("entity_type").asText();
                double score = entity.path("score").asDouble(0.0);
                if (type.isBlank() || !filter.accepts(type, score)) {
                    continue;
                }
                entityTypes.add(type);
                maxConfidence = Math.max(maxConfidence, score);
            }
        }
        if (filter.accepts("US_SSN", LOCAL_SSN_CONFIDENCE)) {
            addLocalSsnDetection(entityTypes, text);
        }

        if (entityTypes.isEmpty()) {
            return new ScanResult.Clean(ENGINE_NAME);
        }

        if (entityTypes.contains("US_SSN")) {
            maxConfidence = Math.max(maxConfidence, LOCAL_SSN_CONFIDENCE);
        }

        log.info("[{}] Presidio: detected {} PII entities (maxConf={})",
                request.envelope().customerId(), entityTypes.size(), maxConfidence);
        return new ScanResult.PiiDetected(ENGINE_NAME, entityTypes, maxConfidence);
    }

    private static void addLocalSsnDetection(List<String> entityTypes, String text) {
        if (!entityTypes.contains("US_SSN") && US_SSN_PATTERN.matcher(text).find()) {
            entityTypes.add("US_SSN");
        }
    }

    private static String readMessageText(ScanRequest request) throws Exception {
        try (InputStream is = request.openDataStream()) {
            return new String(is.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    /** Confidence given to a US_SSN found by the local regex fallback. */
    private static final double LOCAL_SSN_CONFIDENCE = 0.95;

    /** The policy's entity and score filter; empty entities and 0 threshold accept everything. */
    record Filter(List<String> entities, double scoreThreshold) {
        static final Filter NONE = new Filter(List.of(), 0.0);

        static Filter from(CustomerPolicy.ScanningConfig scanning) {
            CustomerPolicy.PresidioConfig p = scanning != null ? scanning.presidio() : null;
            if (p == null) return NONE;
            return new Filter(p.entities(), Math.max(0.0, p.confidenceThreshold()));
        }

        boolean accepts(String entityType, double score) {
            return (entities.isEmpty() || entities.contains(entityType)) && score >= scoreThreshold;
        }
    }

    /** JSON request body for Presidio Analyzer; null filters are left out. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    private record AnalyzeRequest(
            String text,
            String language,
            List<String> entities,
            @JsonProperty("score_threshold") Double scoreThreshold) {}
}
