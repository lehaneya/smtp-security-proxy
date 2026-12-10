package com.smtpproxy.ai.routing;

/**
 * Operator-only per-tenant routing, from {@code AI_TENANT_OVERRIDES_FILE}. Any field left out
 * keeps the default. Tenants can't write this file: it is mounted from a Secret.
 *
 * @param provider  {@code anthropic}, {@code gemini} or {@code openai}
 * @param model     model id
 * @param baseUrl   provider endpoint, e.g. a tenant-dedicated vLLM (10f)
 * @param apiKeyEnv name of the environment variable holding this endpoint's key
 */
public record TenantOverride(String provider, String model, String baseUrl, String apiKeyEnv) {}
