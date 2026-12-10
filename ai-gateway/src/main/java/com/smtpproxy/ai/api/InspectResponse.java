package com.smtpproxy.ai.api;

import com.smtpproxy.ai.llm.LlmFinding;

import java.util.List;

/** {@code 200} answer of {@code POST /v1/inspect}. No findings means nothing was flagged. */
public record InspectResponse(String provider, String model, List<LlmFinding> findings) {}
