package com.smtpproxy.management.apikey;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.smtpproxy.management.customer.CustomerRepository;
import com.smtpproxy.management.multitenancy.TenantSchemaService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultMatcher;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Tenant keys: issued by the operator, scoped to reading the tenant's own policy. */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class TenantApiKeyIntegrationTest {

    private static final String ADMIN = "admin-key";

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("smtp_proxy")
            .withUsername("smtp_proxy")
            .withPassword("smtp_proxy");

    @DynamicPropertySource
    static void datasource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("management.api.key", () -> ADMIN);
    }

    @Autowired MockMvc mvc;
    @Autowired CustomerRepository customerRepo;
    @Autowired TenantApiKeyRepository keyRepo;
    @Autowired TenantSchemaService tenantSchemaService;
    private final ObjectMapper json = new ObjectMapper();

    @BeforeEach
    void cleanDatabase() {
        for (String schema : tenantSchemaService.listExistingTenantSchemas()) {
            tenantSchemaService.dropSchema(schema.substring("tenant_".length()));
        }
        customerRepo.deleteAll();
        keyRepo.deleteAll();
    }

    @Test
    void issuedKeyIsShownOnceAndOnlyItsPrefixIsListed() throws Exception {
        createCustomerWithPolicy("acme");
        JsonNode issued = issueKey("acme");

        assertThat(issued.get("key").asText()).startsWith("smpk_").hasSize(5 + 43);
        mvc.perform(get("/admin/v1/tenants/acme/api-keys").header("X-API-Key", ADMIN))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(1)))
                .andExpect(jsonPath("$[0].keyPrefix", startsWith("smpk_")))
                .andExpect(jsonPath("$[0].key").doesNotExist());
        assertThat(keyRepo.findAll().get(0).getKeyHash())
                .doesNotContain(issued.get("key").asText())
                .hasSize(64);
    }

    @Test
    void issueResponseIsNotCacheable() throws Exception {
        createCustomerWithPolicy("acme");
        mvc.perform(post("/admin/v1/tenants/acme/api-keys").header("X-API-Key", ADMIN))
                .andExpect(status().isCreated())
                .andExpect(header().string("Cache-Control", "no-store"));
    }

    @Test
    void cannotIssueKeyForUnprovisionedTenant() throws Exception {
        mvc.perform(post("/admin/v1/tenants/ghost/api-keys").header("X-API-Key", ADMIN))
                .andExpect(status().isNotFound());
    }

    @Test
    void tenantKeyReadsOnlyItsOwnPolicy() throws Exception {
        createCustomerWithPolicy("acme");
        createCustomerWithPolicy("globex");
        String key = issueKey("acme").get("key").asText();

        mvc.perform(get("/api/v1/policies/acme").header("X-API-Key", key))
                .andExpect(status().isOk());
        mvc.perform(get("/api/v1/policies/globex").header("X-API-Key", key))
                .andExpect(denied());
    }

    @Test
    void tenantKeyCannotWriteOrReachOperatorEndpoints() throws Exception {
        createCustomerWithPolicy("acme");
        String key = issueKey("acme").get("key").asText();

        mvc.perform(put("/api/v1/policies/acme").header("X-API-Key", key)
                        .contentType("application/yaml").content("customerId: acme\nversion: 9\n"))
                .andExpect(denied());
        mvc.perform(delete("/api/v1/policies/acme").header("X-API-Key", key))
                .andExpect(denied());
        mvc.perform(get("/api/v1/policies/acme/versions").header("X-API-Key", key))
                .andExpect(denied());
        mvc.perform(get("/api/v1/customers").header("X-API-Key", key))
                .andExpect(denied());
        mvc.perform(post("/admin/v1/tenants/acme/api-keys").header("X-API-Key", key))
                .andExpect(denied());
        mvc.perform(delete("/admin/v1/tenants/acme").header("X-API-Key", key))
                .andExpect(denied());
    }

    @Test
    void revokedKeyStopsWorkingAndOthersKeepWorking() throws Exception {
        createCustomerWithPolicy("acme");
        JsonNode oldKey = issueKey("acme");
        String newKey = issueKey("acme").get("key").asText();

        mvc.perform(delete("/admin/v1/tenants/acme/api-keys/{id}", oldKey.get("id").asText())
                        .header("X-API-Key", ADMIN))
                .andExpect(status().isNoContent());

        mvc.perform(get("/api/v1/policies/acme").header("X-API-Key", oldKey.get("key").asText()))
                .andExpect(denied());
        mvc.perform(get("/api/v1/policies/acme").header("X-API-Key", newKey))
                .andExpect(status().isOk());
    }

    @Test
    void revokingAnotherTenantsKeyIsNotFound() throws Exception {
        createCustomerWithPolicy("acme");
        createCustomerWithPolicy("globex");
        String acmeKeyId = issueKey("acme").get("id").asText();

        mvc.perform(delete("/admin/v1/tenants/globex/api-keys/{id}", acmeKeyId).header("X-API-Key", ADMIN))
                .andExpect(status().isNotFound());
    }

    @Test
    void deletingCustomerRemovesItsKeys() throws Exception {
        createCustomerWithPolicy("acme");
        issueKey("acme");

        mvc.perform(delete("/api/v1/customers/acme").header("X-API-Key", ADMIN))
                .andExpect(status().isNoContent());

        assertThat(keyRepo.findByCustomerIdOrderByCreatedAtDesc("acme")).isEmpty();
    }

    /** Spring Security answers 403 for both an unknown and an insufficient key. */
    private static ResultMatcher denied() {
        return result -> assertThat(result.getResponse().getStatus()).isIn(401, 403);
    }

    private JsonNode issueKey(String customerId) throws Exception {
        String body = mvc.perform(post("/admin/v1/tenants/{id}/api-keys", customerId)
                        .header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"description\":\"smtp-proxy\"}"))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return json.readTree(body);
    }

    private void createCustomerWithPolicy(String customerId) throws Exception {
        mvc.perform(put("/api/v1/customers/{id}", customerId)
                        .header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"displayName\":\"T\",\"contactEmail\":\"ops@example.com\"}"))
                .andExpect(status().isCreated());
        mvc.perform(put("/api/v1/policies/{id}", customerId)
                        .header("X-API-Key", ADMIN)
                        .contentType("application/yaml")
                        .content("customerId: " + customerId + "\nversion: 1\n"))
                .andExpect(status().isOk());
    }
}
