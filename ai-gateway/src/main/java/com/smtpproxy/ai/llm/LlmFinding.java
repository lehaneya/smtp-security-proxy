package com.smtpproxy.ai.llm;

import com.smtpproxy.common.ai.AiCategory;
import com.smtpproxy.common.ai.AiSeverity;

/** One category the model flagged. {@code reason} names what was asked and by whom; it never quotes the mail. */
public record LlmFinding(AiCategory category, double confidence, AiSeverity severity, String reason) {}
