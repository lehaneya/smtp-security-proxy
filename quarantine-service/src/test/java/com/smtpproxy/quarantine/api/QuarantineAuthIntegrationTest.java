package com.smtpproxy.quarantine.api;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import com.smtpproxy.quarantine.security.ApiKeySecurityConfig;

import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.MutablePropertySources;
import org.springframework.core.env.PropertySource;
import org.springframework.core.env.PropertySourcesPropertyResolver;
import org.springframework.core.io.ClassPathResource;

import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Test plan SEC-QAPI: every quarantine-service endpoint except health and metrics needs the
 * service's {@code X-API-Key}; the key has no built-in default.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class QuarantineAuthIntegrationTest {

    private static final String KEY = "a-real-key-0123456789";

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("quarantine")
            .withUsername("smtp_proxy")
            .withPassword("smtp_proxy");

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("quarantine.api.key", () -> KEY);
        registry.add("quarantine.s3.endpoint", () -> "http://127.0.0.1:1");   // never reached
    }

    @Autowired MockMvc mvc;

    private static final String ID = UUID.randomUUID().toString();

    static MockHttpServletRequestBuilder[] protectedRequests() {
        return new MockHttpServletRequestBuilder[]{
                get("/api/v1/quarantine/acme"),
                get("/api/v1/quarantine/acme/" + ID),
                get("/api/v1/quarantine/acme/" + ID + "/headers"),
                post("/api/v1/quarantine/acme").contentType(MediaType.APPLICATION_JSON).content("{}"),
                post("/api/v1/quarantine/acme/" + ID + "/release"),
                delete("/api/v1/quarantine/acme/" + ID),
                post("/api/v1/quarantine/acme/release").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"ids\":[]}"),
                post("/api/v1/quarantine/acme/delete").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"ids\":[]}"),
                post("/admin/v1/tenants/acme"),
                delete("/admin/v1/tenants/acme"),
        };
    }

    @ParameterizedTest(name = "X-API-Key: \"{0}\"")
    @ValueSource(strings = {"", "dev-key", "wrong", "a-real-key-012345678X", "A-REAL-KEY-0123456789",
            "a-real-key-0123456789 "})
    void wrongOrDefaultKeysAreRefusedEverywhere(String presented) throws Exception {
        for (MockHttpServletRequestBuilder req : protectedRequests()) {
            if (!presented.isEmpty()) req.header("X-API-Key", presented);
            int code = mvc.perform(req).andReturn().getResponse().getStatus();
            assertThat(code).as("%s with key '%s'", req, presented).isIn(401, 403);
        }
    }

    @Test
    void missingHeaderIsRefused() throws Exception {
        for (MockHttpServletRequestBuilder req : protectedRequests()) {
            int code = mvc.perform(req).andReturn().getResponse().getStatus();
            assertThat(code).isIn(401, 403);
        }
    }

    @Test
    void theRightKeyGetsPastAuthentication() throws Exception {
        mvc.perform(post("/admin/v1/tenants/acme").header("X-API-Key", KEY));
        int code = mvc.perform(get("/api/v1/quarantine/acme/" + ID).header("X-API-Key", KEY))
                .andReturn().getResponse().getStatus();
        assertThat(code).isNotIn(401, 403);
    }

    @Test
    void healthNeedsNoKey() throws Exception {
        mvc.perform(get("/actuator/health")).andExpect(status().isOk());
    }

    @Test
    void thereIsNoDefaultKey() {
        assertThatThrownBy(() -> ApiKeySecurityConfig.requireKey(null))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("QUARANTINE_API_KEY");
        assertThatThrownBy(() -> ApiKeySecurityConfig.requireKey("  "))
                .isInstanceOf(IllegalStateException.class);
        assertThat(ApiKeySecurityConfig.requireKey(KEY)).isEqualTo(KEY);
    }

    /** With no env var set, application.yml must not supply a key, or requireKey never fires. */
    @Test
    void applicationYmlHasNoDefaultKey() throws Exception {
        List<PropertySource<?>> yaml = new YamlPropertySourceLoader()
                .load("application", new ClassPathResource("application.yml"));
        MutablePropertySources sources = new MutablePropertySources();
        yaml.forEach(sources::addLast);
        assertThat(new PropertySourcesPropertyResolver(sources).getProperty("quarantine.api.key"))
                .isNullOrEmpty();
    }
}
