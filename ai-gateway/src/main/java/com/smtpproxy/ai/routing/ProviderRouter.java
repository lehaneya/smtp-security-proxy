package com.smtpproxy.ai.routing;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.smtpproxy.ai.llm.AnthropicProvider;
import com.smtpproxy.ai.llm.GeminiProvider;
import com.smtpproxy.ai.llm.LlmProvider;
import com.smtpproxy.ai.llm.OpenAiCompatibleProvider;
import com.smtpproxy.common.tenant.TenantIds;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * Picks the provider and model for a tenant: the operator default ({@code AI_PROVIDER},
 * {@code AI_MODEL}) unless the operator's overrides file names something else for that tenant.
 * Providers are built once per (name, endpoint, key) and reused.
 */
public class ProviderRouter {

    /** What a tenant's request goes to. */
    public record Route(LlmProvider provider, String model) {}

    public static final Set<String> PROVIDERS =
            Set.of(AnthropicProvider.NAME, GeminiProvider.NAME, OpenAiCompatibleProvider.NAME);
    private static final Pattern MODEL = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}");

    private final AiSettings settings;
    private final Map<String, TenantOverride> overrides;
    private final Function<String, String> env;
    private final HttpClient http;
    private final Map<String, LlmProvider> built = new ConcurrentHashMap<>();
    private final Route defaultRoute;

    public ProviderRouter(AiSettings settings, Map<String, TenantOverride> overrides,
                          Function<String, String> env, HttpClient http) {
        this.settings = settings;
        this.env = env;
        this.http = http;
        overrides.forEach((tenant, o) -> validate(tenant, o));
        this.overrides = Map.copyOf(overrides);
        this.defaultRoute = new Route(
                provider(normalise(settings.provider()), null, null), requireModel(settings.model(), "AI_MODEL"));
    }

    public Route route(String customerId) {
        TenantOverride o = overrides.get(customerId);
        if (o == null) return defaultRoute;
        String name = o.provider() != null ? normalise(o.provider()) : defaultRoute.provider().name();
        String model = o.model() != null ? o.model() : defaultRoute.model();
        return new Route(provider(name, o.baseUrl(), o.apiKeyEnv()), model);
    }

    public Route defaultRoute() {
        return defaultRoute;
    }

    /** Tenants with an override, for the startup log. */
    public Set<String> overriddenTenants() {
        return overrides.keySet();
    }

    private LlmProvider provider(String name, String baseUrl, String apiKeyEnv) {
        String keyEnv = apiKeyEnv != null ? apiKeyEnv : switch (name) {
            case AnthropicProvider.NAME -> "AI_ANTHROPIC_API_KEY";
            case GeminiProvider.NAME -> "AI_GEMINI_API_KEY";
            default -> "AI_OPENAI_API_KEY";
        };
        String url = baseUrl != null ? baseUrl : switch (name) {
            case AnthropicProvider.NAME -> settings.anthropicBaseUrl();
            case GeminiProvider.NAME -> settings.geminiBaseUrl();
            default -> settings.openaiBaseUrl();
        };
        return built.computeIfAbsent(name + "|" + url + "|" + keyEnv, k -> {
            String key = env.apply(keyEnv);
            return switch (name) {
                case AnthropicProvider.NAME ->
                        new AnthropicProvider(url, key, settings.anthropicEffort(), settings.maxOutputTokens(), http);
                case GeminiProvider.NAME -> new GeminiProvider(url, key, settings.maxOutputTokens(), http);
                default -> new OpenAiCompatibleProvider(url, key, settings.maxOutputTokens(), http);
            };
        });
    }

    private static String normalise(String provider) {
        String p = provider == null ? "" : provider.strip().toLowerCase(Locale.ROOT);
        if (!PROVIDERS.contains(p)) {
            throw new IllegalArgumentException("unknown AI provider '" + provider + "'; expected one of " + PROVIDERS);
        }
        return p;
    }

    private static String requireModel(String model, String what) {
        if (model == null || !MODEL.matcher(model).matches() || model.contains("..")) {
            throw new IllegalArgumentException(what + " must be a model id, got '" + model + "'");
        }
        return model;
    }

    private static void validate(String tenant, TenantOverride o) {
        TenantIds.validate(tenant);
        if (o == null) throw new IllegalArgumentException("override for " + tenant + " is empty");
        if (o.provider() != null) normalise(o.provider());
        if (o.model() != null) requireModel(o.model(), "model for " + tenant);
        if (o.baseUrl() != null) {
            URI u = URI.create(o.baseUrl());
            if (!"https".equals(u.getScheme()) && !"http".equals(u.getScheme()) || u.getHost() == null) {
                throw new IllegalArgumentException("baseUrl for " + tenant + " must be an http(s) URL");
            }
        }
        if (o.apiKeyEnv() != null && !o.apiKeyEnv().matches("AI_[A-Z0-9_]+")) {
            // Only AI_* variables: an override must not be able to read e.g. DATABASE_PASSWORD.
            throw new IllegalArgumentException("apiKeyEnv for " + tenant + " must name an AI_* variable");
        }
    }

    /** Reads the operator's overrides file: a YAML map of tenant id to {@link TenantOverride}. */
    public static Map<String, TenantOverride> loadOverrides(String file) {
        if (file == null || file.isBlank()) return Map.of();
        try {
            Map<String, TenantOverride> m = new ObjectMapper(new YAMLFactory())
                    .readValue(Files.readAllBytes(Path.of(file)), new TypeReference<>() {});
            return m == null ? Map.of() : m;
        } catch (IOException e) {
            throw new IllegalStateException("cannot read AI_TENANT_OVERRIDES_FILE " + file + ": " + e.getMessage(), e);
        }
    }
}
