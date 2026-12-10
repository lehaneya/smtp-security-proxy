package com.smtpproxy.ai.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.smtpproxy.common.ai.AiCategory;
import com.smtpproxy.common.model.MailDirection;

import java.util.List;

/**
 * Body of {@code POST /v1/inspect}.
 *
 * @param direction  INBOUND or OUTBOUND
 * @param checks     categories to evaluate; all must belong to {@code direction}
 * @param context    the tenant's {@code scanning.ai} context (VIPs, vendors, facts …), opaque JSON
 * @param features   deterministic signals the proxy computed (lookalike domain, VIP spoof …)
 * @param rawMessage the RFC 5322 message, base64; reduced to text here, attachments never read
 * @param maxInputTokens optional tenant cap on the email part; can only lower {@code AI_MAX_INPUT_TOKENS}
 */
public record InspectRequest(MailDirection direction, List<AiCategory> checks, JsonNode context,
                             JsonNode features, String rawMessage, Integer maxInputTokens) {}
