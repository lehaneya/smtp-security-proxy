package com.smtpproxy.management;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Phase 9f: writes the springdoc OpenAPI document to {@code target/openapi.json}. The portal's
 * typed client ({@code portal/src/api/schema.d.ts}) is generated from it, and CI regenerates the
 * client from this file and fails when the committed one differs, so the UI and API can't drift.
 * Locally: {@code mvn -pl management-api test -Dtest=OpenApiExportTest}, then
 * {@code npm --prefix portal run gen:api}.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class OpenApiExportTest {

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("smtp_proxy")
            .withUsername("smtp_proxy")
            .withPassword("smtp_proxy");

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("management.api.key", () -> "admin-key");
    }

    @Autowired MockMvc mvc;

    @Test
    void exportsTheOpenApiDocument() throws Exception {
        String body = mvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        JsonMapper json = JsonMapper.builder().enable(SerializationFeature.INDENT_OUTPUT)
                .enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS).build();
        JsonNode api = json.readTree(body);
        assertThat(api.get("openapi").asText()).startsWith("3.1");
        assertThat(api.at("/paths/~1api~1v1~1me").isMissingNode()).isFalse();
        // springdoc fills in the server from the request; drop it so the file is stable.
        ((com.fasterxml.jackson.databind.node.ObjectNode) api).remove("servers");
        Path out = Path.of("target", "openapi.json");
        Files.createDirectories(out.getParent());
        Files.writeString(out, json.writerWithDefaultPrettyPrinter()
                .writeValueAsString(json.treeToValue(api, Object.class)) + "\n");
    }
}
