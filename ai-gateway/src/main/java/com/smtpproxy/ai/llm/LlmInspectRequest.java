package com.smtpproxy.ai.llm;

import com.smtpproxy.ai.prompt.PromptParts;
import com.smtpproxy.common.ai.AiCategory;

import java.time.Duration;
import java.util.Set;

/**
 * @param model   provider model id
 * @param prompt  the three prompt parts, in cache order
 * @param checks  the categories enabled for this message; findings outside it are invalid output
 * @param timeout the whole provider call, connect to last byte
 */
public record LlmInspectRequest(String model, PromptParts prompt, Set<AiCategory> checks, Duration timeout) {
    public LlmInspectRequest {
        checks = Set.copyOf(checks);
    }
}
