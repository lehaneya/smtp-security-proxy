package com.smtpproxy.ai.llm;

import java.util.concurrent.CompletableFuture;

/**
 * One LLM backend. The prompt and output schema are provider-neutral ({@link LlmInspectRequest});
 * an adapter only maps them to its native API and structured-output feature, and maps the reply
 * back to an {@link LlmVerdict}. A failed call completes exceptionally with an {@link LlmException}.
 */
public interface LlmProvider {

    /** Configuration name: {@code anthropic}, {@code gemini} or {@code openai}. */
    String name();

    CompletableFuture<LlmVerdict> inspect(LlmInspectRequest request);
}
