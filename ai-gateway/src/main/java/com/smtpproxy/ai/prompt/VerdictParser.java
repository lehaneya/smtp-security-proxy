package com.smtpproxy.ai.prompt;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.smtpproxy.ai.llm.LlmException;
import com.smtpproxy.ai.llm.LlmFinding;
import com.smtpproxy.ai.llm.LlmUsage;
import com.smtpproxy.ai.llm.LlmVerdict;
import com.smtpproxy.common.ai.AiCategory;
import com.smtpproxy.common.ai.AiSeverity;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * Turns a model's JSON text into an {@link LlmVerdict}, checking what the schema can't express:
 * confidence within 0..1, only enabled categories, each at most once. Anything else is
 * {@link LlmException.Kind#INVALID_OUTPUT}, which the proxy handles with the tenant's failure mode.
 * The text itself is never put in the exception, so a bad reply can't leak mail into logs.
 */
public final class VerdictParser {

    public static final int MAX_REASON_CHARS = 200;
    private static final ObjectMapper MAPPER = new ObjectMapper()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .enable(DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES)
            .enable(DeserializationFeature.FAIL_ON_MISSING_CREATOR_PROPERTIES);

    private VerdictParser() {}

    @JsonIgnoreProperties(ignoreUnknown = false)
    /** Stray closing brackets, code fences or br tags a model sometimes leaves at the end of a reason. */
    private static final java.util.regex.Pattern TRAILING_JUNK =
            java.util.regex.Pattern.compile("(?:\\s|[}\\]`\\u200b]|</?br\\s*/?>)+$");

    record RawFinding(AiCategory category, double confidence, AiSeverity severity, String reason) {}

    record RawVerdict(List<RawFinding> findings) {}

    public static LlmVerdict parse(String json, Set<AiCategory> enabled, LlmUsage usage) {
        if (json == null || json.isBlank()) {
            throw invalid("empty reply");
        }
        RawVerdict raw;
        try {
            raw = MAPPER.readValue(json, RawVerdict.class);
        } catch (JsonProcessingException e) {
            // Jackson's message quotes the offending value, which is model output: leave it out.
            throw invalid("reply does not match the verdict schema (" + e.getClass().getSimpleName() + ")");
        }
        if (raw == null || raw.findings() == null) throw invalid("no findings array");

        Set<AiCategory> seen = EnumSet.noneOf(AiCategory.class);
        List<LlmFinding> out = new ArrayList<>();
        for (RawFinding f : raw.findings()) {
            if (f == null || f.category() == null || f.severity() == null || f.reason() == null) {
                throw invalid("finding with a missing field");
            }
            if (!enabled.contains(f.category())) throw invalid("category not enabled: " + f.category());
            if (!seen.add(f.category())) throw invalid("category reported twice: " + f.category());
            if (!(f.confidence() >= 0.0 && f.confidence() <= 1.0)) throw invalid("confidence out of range");
            String reason = TRAILING_JUNK.matcher(f.reason().strip()).replaceAll("");
            if (reason.length() > MAX_REASON_CHARS) reason = reason.substring(0, MAX_REASON_CHARS);
            out.add(new LlmFinding(f.category(), f.confidence(), f.severity(), reason));
        }
        return new LlmVerdict(out, usage);
    }

    private static LlmException invalid(String why) {
        return new LlmException(LlmException.Kind.INVALID_OUTPUT, why);
    }
}
