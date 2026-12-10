package com.smtpproxy.management.customer;

import com.smtpproxy.management.multitenancy.QuarantineAdminClient;
import com.smtpproxy.management.multitenancy.TenantSchemaService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.convention.TestBean;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * A quarantine-service failure during create/delete must leave the customer in a state the
 * operator can retry from, not half-provisioned with no way to finish.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class CustomerProvisioningFailureTest {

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
        registry.add("management.api.key", () -> "test-key");
    }

    @Autowired MockMvc mvc;
    @Autowired CustomerRepository repo;
    @Autowired TenantSchemaService schemas;
    @TestBean QuarantineAdminClient quarantine;

    /** Factory for {@link #quarantine}: a stub instead of a Mockito mock, which needs no agent. */
    static QuarantineAdminClient quarantine() {
        return new FlakyQuarantineClient();
    }

    /** Disabled real client (no URL) whose calls fail while {@code down} is set. */
    static class FlakyQuarantineClient extends QuarantineAdminClient {
        volatile boolean down;

        FlakyQuarantineClient() { super("", "unused"); }

        @Override public void provisionTenant(String customerId) {
            if (down) throw new IllegalStateException("quarantine-service down");
        }

        @Override public void deprovisionTenant(String customerId) {
            if (down) throw new IllegalStateException("quarantine-service down");
        }
    }

    private void quarantineDown(boolean down) {
        ((FlakyQuarantineClient) quarantine).down = down;
    }

    private static final String BODY = "{\"displayName\":\"Acme\",\"contactEmail\":\"ops@acme.com\"}";

    @BeforeEach
    void clean() {
        quarantineDown(false);
        for (String schema : schemas.listExistingTenantSchemas()) {
            schemas.dropSchema(schema.substring("tenant_".length()));
        }
        repo.deleteAll();
    }

    @Test
    void failedProvisioningSavesNoRowAndRetrySucceeds() throws Exception {
        quarantineDown(true);
        mvc.perform(put("/api/v1/customers/acme").header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isBadGateway());
        assertThat(repo.existsById("acme")).isFalse();

        quarantineDown(false);
        mvc.perform(put("/api/v1/customers/acme").header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isCreated());
        assertThat(repo.existsById("acme")).isTrue();
        assertThat(schemas.schemaExists("acme")).isTrue();
    }

    @Test
    void failedDeprovisioningKeepsRowAndRetrySucceeds() throws Exception {
        mvc.perform(put("/api/v1/customers/acme").header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isCreated());

        quarantineDown(true);
        mvc.perform(delete("/api/v1/customers/acme").header("X-API-Key", "test-key"))
                .andExpect(status().isBadGateway());
        assertThat(repo.existsById("acme")).isTrue();

        quarantineDown(false);
        mvc.perform(delete("/api/v1/customers/acme").header("X-API-Key", "test-key"))
                .andExpect(status().isNoContent());
        assertThat(repo.existsById("acme")).isFalse();
        assertThat(schemas.schemaExists("acme")).isFalse();
    }
}
