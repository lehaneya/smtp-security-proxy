package com.smtpproxy.ai.minimise;

import java.util.List;
import java.util.Map;

/** Replaces PII in text with typed placeholders before the text can reach a provider. */
public interface Redactor {

    /**
     * @param segments texts to redact (subject, body); analysed together, returned in the same order
     * @throws RedactionException when the text can't be analysed: the caller must not send it
     */
    Result redact(List<String> segments);

    /**
     * @param segments the redacted texts
     * @param counts   placeholders inserted, per entity type (for the log line; never the values)
     */
    record Result(List<String> segments, Map<String, Integer> counts) {
        public Result {
            segments = List.copyOf(segments);
            counts = Map.copyOf(counts);
        }

        public int total() {
            return counts.values().stream().mapToInt(Integer::intValue).sum();
        }
    }

    /** Redaction switched off by the operator ({@code AI_REDACT_PII=false}). */
    Redactor NONE = segments -> new Result(segments, Map.of());
}
