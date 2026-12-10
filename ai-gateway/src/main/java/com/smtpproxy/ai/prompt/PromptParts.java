package com.smtpproxy.ai.prompt;

/**
 * A prompt in three parts, in the order they reach the model, so that providers can reuse the
 * cached prefix: the fixed instructions are the same for every request, the tenant context is
 * the same for every message of a tenant, and only the message part changes per call.
 *
 * @param instructions  fixed system prompt
 * @param tenantContext the tenant's {@code ai} context as canonical JSON, labelled
 * @param message       enabled checks, features and the extracted email
 */
public record PromptParts(String instructions, String tenantContext, String message) {}
