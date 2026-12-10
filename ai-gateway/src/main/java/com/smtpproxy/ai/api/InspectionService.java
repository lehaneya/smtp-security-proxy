package com.smtpproxy.ai.api;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.smtpproxy.ai.minimise.MessageMinimiser;
import com.smtpproxy.ai.llm.LlmException;
import com.smtpproxy.ai.llm.LlmFinding;
import com.smtpproxy.ai.llm.LlmInspectRequest;
import com.smtpproxy.ai.llm.LlmVerdict;
import com.smtpproxy.ai.minimise.RedactionException;
import com.smtpproxy.ai.prompt.PromptBuilder;
import com.smtpproxy.ai.prompt.PromptParts;
import com.smtpproxy.ai.routing.AiSettings;
import com.smtpproxy.ai.routing.ProviderRouter;
import com.smtpproxy.common.ai.AiCategory;
import com.smtpproxy.common.model.MailDirection;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.EnumSet;
import java.util.Set;
import java.util.concurrent.CompletionException;
import java.util.stream.Collectors;

/**
 * Validates a request, minimises the message (text only, token cap, PII redaction), builds the
 * prompt, routes it to the tenant's provider and returns the validated verdict. Logs one line per
 * call with the verdict, tokens, redaction counts and latency; never the prompt, the message or
 * the model's reply.
 */
public class InspectionService {

    private static final Logger log = LoggerFactory.getLogger(InspectionService.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final int MAX_FEATURES_BYTES = 4_096;

    private final AiSettings settings;
    private final ProviderRouter router;
    private final PromptBuilder prompts;
    private final MessageMinimiser minimiser;

    public InspectionService(AiSettings settings, ProviderRouter router, PromptBuilder prompts,
                             MessageMinimiser minimiser) {
        this.settings = settings;
        this.router = router;
        this.prompts = prompts;
        this.minimiser = minimiser;
    }

    public InspectResponse inspect(String tenant, InspectRequest req) {
        if (req.direction() == null || req.direction() == MailDirection.ANY) {
            throw new BadRequestException("direction must be INBOUND or OUTBOUND");
        }
        if (req.checks() == null || req.checks().isEmpty()) throw new BadRequestException("checks is empty");
        Set<AiCategory> checks = EnumSet.noneOf(AiCategory.class);
        for (AiCategory c : req.checks()) {
            if (c == null) throw new BadRequestException("unknown category in checks");
            if (c.direction() != req.direction()) {
                throw new BadRequestException(c + " is an " + c.direction() + " check");
            }
            checks.add(c);
        }
        requireObject(req.context(), "context", settings.maxContextBytes());
        requireObject(req.features(), "features", MAX_FEATURES_BYTES);
        if (req.rawMessage() == null) throw new BadRequestException("rawMessage is missing");
        if (req.maxInputTokens() != null && req.maxInputTokens() <= 0) {
            throw new BadRequestException("maxInputTokens must be positive");
        }

        byte[] raw;
        try {
            raw = Base64.getMimeDecoder().decode(req.rawMessage());
        } catch (IllegalArgumentException e) {
            throw new BadRequestException("rawMessage is not base64");
        }
        if (raw.length > settings.maxMessageBytes()) {
            throw new BadRequestException(413, "rawMessage exceeds " + settings.maxMessageBytes() + " bytes");
        }
        long start = System.nanoTime();
        MessageMinimiser.Minimised email;
        try {
            email = minimiser.minimise(raw, req.maxInputTokens());
        } catch (IOException e) {
            throw new BadRequestException("rawMessage is not a parseable message");
        } catch (RedactionException e) {
            log.warn("ai error tenant={} direction={} error=REDACTION_UNAVAILABLE latencyMs={} detail={}",
                    tenant, req.direction(), millis(start), e.getMessage());
            throw e;
        }

        PromptParts prompt = prompts.build(req.direction(), checks, req.context(), req.features(), email.email());
        ProviderRouter.Route route = router.route(tenant);
        Duration timeout = Duration.ofSeconds(settings.timeoutSeconds());
        try {
            LlmVerdict verdict = route.provider()
                    .inspect(new LlmInspectRequest(route.model(), prompt, checks, timeout))
                    .join();
            log.info("ai verdict tenant={} provider={} model={} direction={} findings=[{}] latencyMs={} "
                            + "tokensIn={} tokensOut={} cacheRead={} emailTokensEst={} truncated={} redacted={}",
                    tenant, route.provider().name(), route.model(), req.direction(), summary(verdict),
                    millis(start), verdict.usage().inputTokens(), verdict.usage().outputTokens(),
                    verdict.usage().cacheReadTokens(), email.estimatedTokens(), email.email().truncated(),
                    email.redactions());
            return new InspectResponse(route.provider().name(), route.model(), verdict.findings());
        } catch (CompletionException e) {
            LlmException err = e.getCause() instanceof LlmException le ? le
                    : new LlmException(LlmException.Kind.PROVIDER_ERROR, String.valueOf(e.getCause()), null, e);
            log.warn("ai error tenant={} provider={} model={} direction={} error={} latencyMs={} detail={}",
                    tenant, route.provider().name(), route.model(), req.direction(), err.kind(), millis(start),
                    err.getMessage());
            throw err;
        }
    }

    private static void requireObject(JsonNode node, String field, int maxBytes) {
        if (node == null || node.isNull()) return;
        if (!node.isObject()) throw new BadRequestException(field + " must be a JSON object");
        try {
            if (MAPPER.writeValueAsString(node).getBytes(StandardCharsets.UTF_8).length > maxBytes) {
                throw new BadRequestException(field + " exceeds " + maxBytes + " bytes");
            }
        } catch (JsonProcessingException e) {
            throw new BadRequestException(field + " is not serialisable");
        }
    }

    private static String summary(LlmVerdict v) {
        return v.findings().stream()
                .map((LlmFinding f) -> f.category() + ":" + String.format("%.2f", f.confidence()))
                .collect(Collectors.joining(","));
    }

    private static long millis(long startNanos) {
        return (System.nanoTime() - startNanos) / 1_000_000;
    }
}
