package com.smtpproxy.ai.routing;

import com.smtpproxy.ai.llm.HttpLlmProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ProviderRouterTest {

    static AiSettings settings(String provider, String model) {
        return new AiSettings(provider, model, "https://api.anthropic.com", "low",
                "https://generativelanguage.googleapis.com", "https://api.openai.com/v1",
                2048, 8, 1_048_576, 16_384, 50_000, 8_000, AiSettings.Redaction.off(), null, "https://management-api:8080");
    }

    static ProviderRouter router(AiSettings s, Map<String, TenantOverride> o) {
        return new ProviderRouter(s, o, k -> "key-of-" + k, HttpLlmProvider.defaultClient());
    }

    @Test
    void defaultsFromEnv() {
        ProviderRouter r = router(settings("Anthropic", "claude-sonnet-5-5"), Map.of());
        assertThat(r.route("acme").provider().name()).isEqualTo("anthropic");
        assertThat(r.route("acme").model()).isEqualTo("claude-sonnet-5-5");
    }

    @Test
    void overrideFileRoutesOneTenant(@TempDir Path dir) throws Exception {
        Path f = dir.resolve("overrides.yaml");
        Files.writeString(f, """
                globex:
                  provider: openai
                  model: llama-3.3-70b
                  baseUrl: http://vllm.globex.svc:8000/v1
                  apiKeyEnv: AI_GLOBEX_VLLM_KEY
                initech:
                  model: claude-sonnet-5-5
                """);
        ProviderRouter r = router(settings("anthropic", "claude-sonnet-5-5"), ProviderRouter.loadOverrides(f.toString()));
        assertThat(r.route("globex").provider().name()).isEqualTo("openai");
        assertThat(r.route("globex").model()).isEqualTo("llama-3.3-70b");
        assertThat(r.route("initech").provider().name()).isEqualTo("anthropic");
        assertThat(r.route("initech").model()).isEqualTo("claude-sonnet-5-5");
        assertThat(r.route("acme").model()).isEqualTo("claude-sonnet-5-5");
        assertThat(r.overriddenTenants()).containsExactlyInAnyOrder("globex", "initech");
    }

    @Test
    void overrideCannotReadNonAiVariables() {
        assertThatThrownBy(() -> router(settings("anthropic", "m"),
                Map.of("acme", new TenantOverride(null, null, null, "DATABASE_PASSWORD"))))
                .hasMessageContaining("AI_*");
    }

    @Test
    void badConfigFailsAtStartup() {
        assertThatThrownBy(() -> router(settings("bedrock", "m"), Map.of())).hasMessageContaining("unknown AI provider");
        assertThatThrownBy(() -> router(settings("anthropic", ""), Map.of())).hasMessageContaining("AI_MODEL");
        assertThatThrownBy(() -> router(settings("anthropic", "m"),
                Map.of("acme", new TenantOverride(null, "../../x y", null, null)))).hasMessageContaining("model");
        assertThatThrownBy(() -> router(settings("anthropic", "m"),
                Map.of("acme", new TenantOverride(null, null, "file:///etc/passwd", null)))).hasMessageContaining("http");
        assertThatThrownBy(() -> router(settings("anthropic", "m"),
                Map.of("Bad-Tenant", new TenantOverride(null, "m", null, null)))).hasMessageContaining("customerId");
    }
}
