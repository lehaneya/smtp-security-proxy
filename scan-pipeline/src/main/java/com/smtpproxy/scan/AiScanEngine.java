package com.smtpproxy.scan;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.smtpproxy.common.ai.AiCategory;
import com.smtpproxy.common.ai.AiSeverity;
import com.smtpproxy.common.engine.ScanEngine;
import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.model.ScanRequest;
import com.smtpproxy.common.model.ScanResult;
import com.smtpproxy.scan.ai.BecPreChecks;
import com.smtpproxy.scan.ai.ContentPreChecks;
import com.smtpproxy.scan.ai.MessageView;
import com.smtpproxy.scan.ai.SenderHistory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;

/**
 * AI content inspection (Phase 10): computes the deterministic BEC pre-checks, then asks the shared
 * ai-gateway ({@code POST /v1/inspect}) which of the enabled categories the message shows.
 *
 * <ul>
 *   <li>Runs only when the tenant's {@code scanning.ai} enables it and lists checks for the
 *       message's direction ({@link ScanOrchestrator#isEnabled}).</li>
 *   <li>Sends a reduced message ({@link MessageView#reducedMessage()}: address headers, subject,
 *       first text body), never attachments. The gateway minimises it again on its side.</li>
 *   <li>Authenticates with the tenant's own key ({@code X-Customer-Id} / {@code X-API-Key}).</li>
 *   <li>No findings → {@link ScanResult.Clean}; findings → {@link ScanResult.AiFinding}.</li>
 *   <li>Any failure (gateway down, non-200, timeout, unparseable message) follows the tenant's
 *       {@code failMode}: {@code OPEN} → {@link ScanResult.Unscanned}, {@code CLOSED} →
 *       {@link ScanResult.SuspiciousContent}. Under {@code OPEN}, a VIP display-name spoof found
 *       by the pre-checks still yields a {@code BEC_IMPERSONATION} finding at
 *       {@link #PRE_CHECK_CONFIDENCE}: tag tier with the default rules, never a quarantine on
 *       the pre-check alone.</li>
 *   <li>With {@code scanning.ai.senderHistory} and a management API, the {@link SenderHistory}
 *       answers (first contact, new domains, changed vendor bank details) are added to the
 *       features, and a message delivered without an AI finding is recorded in it
 *       ({@link #finished}). With history on, the engine also runs for a direction without
 *       checks, only to record.</li>
 * </ul>
 *
 * <p>Thread-safe: {@link HttpClient} and {@link ObjectMapper} are both thread-safe.
 */
public class AiScanEngine implements ScanEngine {

    private static final Logger log = LoggerFactory.getLogger(AiScanEngine.class);
    public static final String ENGINE_NAME = "ai";
    static final double PRE_CHECK_CONFIDENCE = 0.6;
    private static final int MAX_REASON = 200;
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final URI inspectUrl;           // null: no gateway configured
    private final String apiKey;
    private final Duration timeoutCeiling;
    private final Set<String> trustedAuthservIds;
    private final HttpClient httpClient;
    private final ExecutorService executor;
    private final SenderHistory history;    // null: no management API, history off

    /**
     * @param gatewayBaseUrl ai-gateway base URL ({@code https://ai-gateway.ai-gateway.svc:8443}); blank
     *                       means none, and every AI check fails with the tenant's {@code failMode}
     * @param apiKey         the tenant key sent as {@code X-API-Key}
     * @param timeoutCeiling the operator's {@code SCAN_ENGINE_TIMEOUT_SECONDS}
     * @param trustedAuthservIds {@code AI_TRUSTED_AUTHSERV_IDS}: whose {@code Authentication-Results} to read
     */
    public AiScanEngine(String gatewayBaseUrl, String apiKey, Duration timeoutCeiling,
                        Set<String> trustedAuthservIds, ExecutorService executor) {
        this(gatewayBaseUrl, apiKey, timeoutCeiling, trustedAuthservIds, executor, (SenderHistory) null);
    }

    /** @param history the tenant's sender history, or null when the policy doesn't come from the management API */
    public AiScanEngine(String gatewayBaseUrl, String apiKey, Duration timeoutCeiling,
                        Set<String> trustedAuthservIds, ExecutorService executor, SenderHistory history) {
        this(gatewayBaseUrl, apiKey, timeoutCeiling, trustedAuthservIds, executor,
                HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build(), history);
    }

    AiScanEngine(String gatewayBaseUrl, String apiKey, Duration timeoutCeiling, Set<String> trustedAuthservIds,
                 ExecutorService executor, HttpClient httpClient) {
        this(gatewayBaseUrl, apiKey, timeoutCeiling, trustedAuthservIds, executor, httpClient, null);
    }

    AiScanEngine(String gatewayBaseUrl, String apiKey, Duration timeoutCeiling, Set<String> trustedAuthservIds,
                 ExecutorService executor, HttpClient httpClient, SenderHistory history) {
        this.inspectUrl = gatewayBaseUrl == null || gatewayBaseUrl.isBlank() ? null
                : URI.create(gatewayBaseUrl.replaceAll("/+$", "") + "/v1/inspect");
        this.apiKey = apiKey == null ? "" : apiKey;
        this.timeoutCeiling = timeoutCeiling;
        this.trustedAuthservIds = trustedAuthservIds == null ? Set.of() : Set.copyOf(trustedAuthservIds);
        this.executor = executor;
        this.httpClient = httpClient;
        this.history = history;
    }

    @Override
    public String engineName() {
        return ENGINE_NAME;
    }

    @Override
    public CompletableFuture<ScanResult> scan(ScanRequest request) {
        return CompletableFuture.supplyAsync(() -> doScan(request), executor);
    }

    /** Used by the orchestrator when the call itself times out: the tenant's fail mode, no pre-check. */
    @Override
    public ScanResult failureResult(ScanRequest request, String reason) {
        return failed(request, null, reason);
    }

    /** Records the message in the sender history if it was delivered (and was remembered by the scan). */
    @Override
    public void finished(ScanRequest request, boolean delivered) {
        if (history != null) history.finished(request.dataPath(), delivered);
    }

    private ScanResult doScan(ScanRequest request) {
        CustomerPolicy.AiConfig ai = request.scanning() != null ? request.scanning().ai() : null;
        MailDirection direction = request.envelope().direction();
        if (ai == null || !ai.enabled()) {
            return new ScanResult.Clean(ENGINE_NAME);
        }
        boolean keepHistory = ai.senderHistory() && history != null;
        List<AiCategory> checks = ai.checksFor(direction);
        if (checks.isEmpty() && !keepHistory) {
            return new ScanResult.Clean(ENGINE_NAME);
        }
        String tenant = request.envelope().customerId();

        MessageView view;
        try (InputStream in = request.openDataStream()) {
            view = MessageView.parse(in);
        } catch (IOException e) {
            return checks.isEmpty() ? new ScanResult.Clean(ENGINE_NAME)
                    : failed(request, null, "message could not be read: " + e.getMessage());
        }
        Map<String, Object> features = new java.util.LinkedHashMap<>(
                BecPreChecks.compute(view, direction, ai.bec(), request.domains()));
        features.putAll(ContentPreChecks.compute(view, direction, ai, trustedAuthservIds));

        SenderHistory.Facts facts = keepHistory
                ? SenderHistory.facts(view, request.envelope(), ai.bec(), request.domains(),
                        resembledVendor(features, ai.bec()))
                : null;
        if (checks.isEmpty()) {
            if (facts != null) history.remember(request.dataPath(), tenant, facts.observation());
            return new ScanResult.Clean(ENGINE_NAME);
        }
        if (facts != null && facts.lookup() != null) {
            Duration t = ScanOrchestrator.timeoutFor(ENGINE_NAME, request.scanning(), timeoutCeiling);
            features.putAll(history.lookup(tenant, facts.lookup(),
                    Duration.ofMillis(Math.max(200, Math.min(1000, t.toMillis() / 4)))));
        }

        ScanResult result = inspect(request, ai, checks, features, view);
        // Only mail delivered without an AI finding becomes "known": never a suspected BEC.
        if (facts != null && (result instanceof ScanResult.Clean || result instanceof ScanResult.Unscanned)) {
            history.remember(request.dataPath(), tenant, facts.observation());
        }
        return result;
    }

    /** The known vendor a lookalike sender domain resembles, from the pre-check; null otherwise. */
    private static String resembledVendor(Map<String, Object> features, CustomerPolicy.BecContext bec) {
        if (features.get(BecPreChecks.LOOKALIKE) instanceof Map<?, ?> look
                && look.get("resembles") instanceof String r && bec.knownVendors().contains(r)) {
            return r;
        }
        return null;
    }

    private ScanResult inspect(ScanRequest request, CustomerPolicy.AiConfig ai, List<AiCategory> checks,
                               Map<String, Object> features, MessageView view) {
        String tenant = request.envelope().customerId();
        MailDirection direction = request.envelope().direction();
        if (inspectUrl == null) {
            return failed(request, features, "AI gateway not configured");
        }
        try {
            String body = MAPPER.writeValueAsString(requestBody(direction, checks, ai, features, view));
            Duration timeout = ScanOrchestrator.timeoutFor(ENGINE_NAME, request.scanning(), timeoutCeiling);
            HttpRequest httpReq = HttpRequest.newBuilder(inspectUrl)
                    // a little under the orchestrator's limit, so the pre-check fallback still applies
                    .timeout(timeout.minusMillis(Math.min(500, timeout.toMillis() / 10)))
                    .header("Content-Type", "application/json")
                    .header("X-Customer-Id", tenant)
                    .header("X-API-Key", apiKey)
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .build();
            HttpResponse<String> resp = httpClient.send(httpReq, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() != 200) {
                return failed(request, features, "gateway HTTP " + resp.statusCode() + " " + errorKind(resp.body()));
            }
            return parse(tenant, resp.body(), EnumSet.copyOf(checks));
        } catch (HttpTimeoutException e) {
            return failed(request, features, "gateway timed out");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return failed(request, features, "interrupted");
        } catch (Exception e) {
            return failed(request, features, "gateway call failed: " + e.getClass().getSimpleName());
        }
    }

    private static ObjectNode requestBody(MailDirection direction, List<AiCategory> checks,
                                          CustomerPolicy.AiConfig ai, Map<String, Object> features,
                                          MessageView view) {
        ObjectNode root = MAPPER.createObjectNode();
        root.put("direction", direction.name());
        ArrayNode c = root.putArray("checks");
        checks.forEach(cat -> c.add(cat.name()));
        root.set("context", context(ai));
        root.set("features", MAPPER.valueToTree(features));
        if (ai.maxInputTokens() != null) root.put("maxInputTokens", ai.maxInputTokens());
        root.put("rawMessage", Base64.getEncoder().encodeToString(view.reducedMessage()));
        return root;
    }

    /**
     * The tenant context the model judges against: the BEC context, plus the 10c fields that are
     * set. Empty fields are left out, so the prompt (and its cache key) only changes when they do.
     */
    static ObjectNode context(CustomerPolicy.AiConfig ai) {
        ObjectNode c = MAPPER.createObjectNode();
        c.set("bec", MAPPER.valueToTree(ai.bec()));
        putList(c, "proprietaryTerms", ai.proprietaryTerms());
        putList(c, "forbiddenPhrases", ai.forbiddenPhrases());
        if (ai.brandVoice() != null) c.put("brandVoice", ai.brandVoice());
        putList(c, "facts", ai.facts());
        putList(c, "approvedPricing", ai.approvedPricing());
        return c;
    }

    private static void putList(ObjectNode node, String name, List<String> values) {
        if (!values.isEmpty()) node.set(name, MAPPER.valueToTree(values));
    }

    /** Findings of enabled categories only, each once; reasons kept to one line of 200 characters. */
    static ScanResult parse(String tenant, String body, Set<AiCategory> enabled) throws IOException {
        JsonNode root = MAPPER.readTree(body);
        List<ScanResult.AiFinding.Finding> findings = new ArrayList<>();
        Set<AiCategory> seen = EnumSet.noneOf(AiCategory.class);
        for (JsonNode f : root.path("findings")) {
            AiCategory category;
            try {
                category = AiCategory.valueOf(f.path("category").asText());
            } catch (IllegalArgumentException e) {
                continue;
            }
            if (!enabled.contains(category) || !seen.add(category)) continue;
            double confidence = Math.clamp(f.path("confidence").asDouble(0), 0.0, 1.0);
            AiSeverity severity;
            try {
                severity = AiSeverity.valueOf(f.path("severity").asText("MEDIUM"));
            } catch (IllegalArgumentException e) {
                severity = AiSeverity.MEDIUM;
            }
            findings.add(new ScanResult.AiFinding.Finding(category, confidence, severity,
                    oneLine(f.path("reason").asText(""))));
        }
        log.info("[{}] AI inspection ({} via {}): {}", tenant, root.path("model").asText("?"),
                root.path("provider").asText("?"), findings.isEmpty() ? "no findings"
                        : findings.stream().map(x -> x.category() + "=" + x.confidence()).toList());
        return findings.isEmpty() ? new ScanResult.Clean(ENGINE_NAME) : new ScanResult.AiFinding(ENGINE_NAME, findings);
    }

    private ScanResult failed(ScanRequest request, Map<String, Object> features, String reason) {
        CustomerPolicy.AiConfig ai = request.scanning() != null ? request.scanning().ai() : null;
        String tenant = request.envelope().customerId();
        if (ai != null && ai.failMode() == CustomerPolicy.AiConfig.FailMode.CLOSED) {
            log.warn("[{}] AI inspection failed, failMode CLOSED: {}", tenant, reason);
            return new ScanResult.SuspiciousContent(ENGINE_NAME, "AI inspection unavailable: " + reason);
        }
        if (features != null && features.get(BecPreChecks.VIP_SPOOF) instanceof Map<?, ?> spoof
                && ai != null && ai.checksFor(request.envelope().direction()).contains(AiCategory.BEC_IMPERSONATION)) {
            log.warn("[{}] AI inspection failed ({}); VIP display-name spoof from the pre-check", tenant, reason);
            return new ScanResult.AiFinding(ENGINE_NAME, List.of(new ScanResult.AiFinding.Finding(
                    AiCategory.BEC_IMPERSONATION, PRE_CHECK_CONFIDENCE, AiSeverity.HIGH,
                    oneLine("Pre-check only (AI unavailable): display name of " + spoof.get("vip")
                            + " from an address not on their list"))));
        }
        log.warn("[{}] AI inspection failed, failMode OPEN, delivering unscanned: {}", tenant, reason);
        return new ScanResult.Unscanned(ENGINE_NAME, reason);
    }

    private static String errorKind(String body) {
        try {
            String kind = MAPPER.readTree(body).path("error").asText("");
            return kind.matches("[A-Z_]{1,40}") ? kind : "";
        } catch (Exception e) {
            return "";
        }
    }

    static String oneLine(String s) {
        String t = s.replaceAll("[\\p{Cntrl}\\u2028\\u2029]+", " ").strip();
        return t.length() > MAX_REASON ? t.substring(0, MAX_REASON) : t;
    }

    @Override
    public String toString() {
        return "AiScanEngine[" + (inspectUrl != null ? inspectUrl : "no gateway") + "]";
    }
}
