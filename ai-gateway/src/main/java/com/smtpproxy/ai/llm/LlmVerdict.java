package com.smtpproxy.ai.llm;

import java.util.List;

/** The validated answer for one message: no findings means nothing was flagged. */
public record LlmVerdict(List<LlmFinding> findings, LlmUsage usage) {
    public LlmVerdict {
        findings = List.copyOf(findings);
    }
}
