package com.smtpproxy.management.smtpuser;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.smtpproxy.management.apikey.TenantApiKeyRepository;
import com.smtpproxy.management.customer.CustomerRepository;
import com.smtpproxy.management.multitenancy.TenantSchemaService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.bcrypt.BCrypt;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultMatcher;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** SMTP AUTH users (Phase 8d) and the read-only policy-reader key. */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class SmtpUserIntegrationTest {

    private static final String ADMIN = "admin-key";
    private static final String READER = "reader-key";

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
        registry.add("management.api.policy-reader-key", () -> READER);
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
    void createWithPasswordStoresOnlyABcryptHashAndNeverEchoesIt() throws Exception {
        createCustomer("acme");
        mvc.perform(post("/api/v1/customers/acme/smtp-users").header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"scanner@acme.test\",\"password\":\"a-long-password-1\"}"))
                .andExpect(status().isCreated())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.username").value("scanner@acme.test"))
                .andExpect(jsonPath("$.password").doesNotExist());

        mvc.perform(get("/api/v1/customers/acme/smtp-users").header("X-API-Key", ADMIN))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content", hasSize(1)))
                .andExpect(jsonPath("$.content[0].username").value("scanner@acme.test"))
                .andExpect(jsonPath("$.content[0].passwordHash").doesNotExist());

        JsonNode creds = credentials("acme", ADMIN);
        String hash = creds.get(0).get("passwordHash").asText();
        assertThat(hash).startsWith("$2a$10$").doesNotContain("a-long-password-1");
        // The proxy verifies with the same BCrypt the API hashed with.
        assertThat(BCrypt.checkpw("a-long-password-1", hash)).isTrue();
    }

    @Test
    void generatedPasswordIsReturnedOnceAndWorks() throws Exception {
        createCustomer("acme");
        String body = mvc.perform(post("/api/v1/customers/acme/smtp-users").header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"username\":\"relay\"}"))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        String password = json.readTree(body).get("password").asText();
        assertThat(password).hasSize(24);
        assertThat(BCrypt.checkpw(password, credentials("acme", ADMIN).get(0).get("passwordHash").asText())).isTrue();
    }

    @Test
    void resetPasswordChangesTheHashAndDeleteRemovesTheUser() throws Exception {
        createCustomer("acme");
        createUser("acme", "relay", "first-password-123");
        String before = credentials("acme", ADMIN).get(0).get("passwordHash").asText();

        mvc.perform(put("/api/v1/customers/acme/smtp-users/relay/password").header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"password\":\"second-password-456\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.password").doesNotExist());
        String after = credentials("acme", ADMIN).get(0).get("passwordHash").asText();
        assertThat(after).isNotEqualTo(before);
        assertThat(BCrypt.checkpw("second-password-456", after)).isTrue();

        mvc.perform(delete("/api/v1/customers/acme/smtp-users/relay").header("X-API-Key", ADMIN))
                .andExpect(status().isNoContent());
        assertThat(credentials("acme", ADMIN)).isEmpty();
        mvc.perform(delete("/api/v1/customers/acme/smtp-users/relay").header("X-API-Key", ADMIN))
                .andExpect(status().isNotFound());
    }

    @Test
    void validationAndConflicts() throws Exception {
        createCustomer("acme");
        createUser("acme", "relay", "first-password-123");
        mvc.perform(post("/api/v1/customers/acme/smtp-users").header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"relay\",\"password\":\"another-password-1\"}"))
                .andExpect(status().isConflict());
        mvc.perform(post("/api/v1/customers/acme/smtp-users").header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"bad user\",\"password\":\"another-password-1\"}"))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/api/v1/customers/acme/smtp-users").header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"short\",\"password\":\"tooshort\"}"))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/api/v1/customers/acme/smtp-users").header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"long\",\"password\":\"" + "x".repeat(73) + "\"}"))
                .andExpect(status().isBadRequest());
        mvc.perform(get("/api/v1/customers/ghost/smtp-users").header("X-API-Key", ADMIN))
                .andExpect(status().isNotFound());
    }

    @Test
    void credentialsAreEtaggedAndUsersAreIsolatedPerTenant() throws Exception {
        createCustomer("acme");
        createCustomer("globex");
        createUser("acme", "relay", "first-password-123");

        String etag = mvc.perform(get("/api/v1/customers/acme/smtp-users/credentials").header("X-API-Key", ADMIN))
                .andExpect(status().isOk())
                .andReturn().getResponse().getHeader("ETag");
        mvc.perform(get("/api/v1/customers/acme/smtp-users/credentials").header("X-API-Key", ADMIN)
                        .header("If-None-Match", etag))
                .andExpect(status().isNotModified());

        assertThat(credentials("globex", ADMIN)).isEmpty();   // schema-per-tenant

        createUser("acme", "second", "another-password-1");
        mvc.perform(get("/api/v1/customers/acme/smtp-users/credentials").header("X-API-Key", ADMIN)
                        .header("If-None-Match", etag))
                .andExpect(status().isOk());
    }

    @Test
    void tenantKeyReadsOnlyItsOwnCredentialsAndCannotManageUsers() throws Exception {
        createCustomer("acme");
        createCustomer("globex");
        String key = issueKey("acme");

        mvc.perform(get("/api/v1/customers/acme/smtp-users/credentials").header("X-API-Key", key))
                .andExpect(status().isOk());
        mvc.perform(get("/api/v1/customers/globex/smtp-users/credentials").header("X-API-Key", key))
                .andExpect(denied());
        mvc.perform(get("/api/v1/customers/acme/smtp-users").header("X-API-Key", key))
                .andExpect(denied());
        mvc.perform(post("/api/v1/customers/acme/smtp-users").header("X-API-Key", key)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"evil\",\"password\":\"another-password-1\"}"))
                .andExpect(denied());
    }

    @Test
    void policyReaderKeyReadsAnyPolicyAndNothingElse() throws Exception {
        createCustomer("acme");
        mvc.perform(put("/api/v1/policies/acme").header("X-API-Key", ADMIN)
                        .contentType("application/yaml").content("customerId: acme\nversion: 1\n"))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/policies/acme").header("X-API-Key", READER))
                .andExpect(status().isOk());
        mvc.perform(put("/api/v1/policies/acme").header("X-API-Key", READER)
                        .contentType("application/yaml").content("customerId: acme\nversion: 2\n"))
                .andExpect(denied());
        mvc.perform(get("/api/v1/policies/acme/versions").header("X-API-Key", READER))
                .andExpect(denied());
        mvc.perform(get("/api/v1/customers/acme/smtp-users/credentials").header("X-API-Key", READER))
                .andExpect(denied());
        mvc.perform(get("/api/v1/customers").header("X-API-Key", READER))
                .andExpect(denied());
        mvc.perform(post("/admin/v1/tenants/acme/api-keys").header("X-API-Key", READER))
                .andExpect(denied());
    }

    private static ResultMatcher denied() {
        return result -> assertThat(result.getResponse().getStatus()).isIn(401, 403);
    }

    private JsonNode credentials(String customerId, String key) throws Exception {
        return json.readTree(mvc.perform(get("/api/v1/customers/{id}/smtp-users/credentials", customerId)
                        .header("X-API-Key", key))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());
    }

    private void createUser(String customerId, String username, String password) throws Exception {
        mvc.perform(post("/api/v1/customers/{id}/smtp-users", customerId).header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"" + username + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isCreated());
    }

    private String issueKey(String customerId) throws Exception {
        String body = mvc.perform(post("/admin/v1/tenants/{id}/api-keys", customerId).header("X-API-Key", ADMIN))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return json.readTree(body).get("key").asText();
    }

    private void createCustomer(String customerId) throws Exception {
        mvc.perform(put("/api/v1/customers/{id}", customerId)
                        .header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"displayName\":\"T\",\"contactEmail\":\"ops@example.com\"}"))
                .andExpect(status().isCreated());
    }
}
