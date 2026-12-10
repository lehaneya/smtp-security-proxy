package com.smtpproxy.ai.llm;

/** Token counts of one call, as the provider reports them (0 when it doesn't). */
public record LlmUsage(long inputTokens, long outputTokens, long cacheReadTokens) {
    public static final LlmUsage NONE = new LlmUsage(0, 0, 0);
}
