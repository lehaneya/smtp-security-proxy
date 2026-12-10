package com.smtpproxy.management.customer;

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
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class CustomerControllerIntegrationTest {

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
    @Autowired TenantSchemaService tenantSchemaService;

    @BeforeEach
    void cleanDatabase() {
        for (String schema : tenantSchemaService.listExistingTenantSchemas()) {
            tenantSchemaService.dropSchema(schema.substring("tenant_".length()));
        }
        repo.deleteAll();
    }

    private static final String BODY = """
            {"displayName":"Acme Corp","contactEmail":"ops@acme.com"}
            """;

    @Test
    void createAndGetCustomer() throws Exception {
        mvc.perform(put("/api/v1/customers/acme")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(BODY))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.customerId").value("acme"))
                .andExpect(jsonPath("$.displayName").value("Acme Corp"));

        mvc.perform(get("/api/v1/customers/acme").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.contactEmail").value("ops@acme.com"));
    }

    @Test
    void updateIsIdempotent() throws Exception {
        mvc.perform(put("/api/v1/customers/acme2")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(BODY))
                .andExpect(status().isCreated());

        mvc.perform(put("/api/v1/customers/acme2")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"displayName\":\"Acme Updated\",\"contactEmail\":\"new@acme.com\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.displayName").value("Acme Updated"));
    }

    @Test
    void listReturnsAllCustomers() throws Exception {
        mvc.perform(put("/api/v1/customers/c1")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(BODY))
                .andExpect(status().isCreated());
        mvc.perform(put("/api/v1/customers/c2")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(BODY))
                .andExpect(status().isCreated());

        mvc.perform(get("/api/v1/customers").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content", hasSize(2)));
    }

    @Test
    void deleteCustomer() throws Exception {
        mvc.perform(put("/api/v1/customers/del")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(BODY))
                .andExpect(status().isCreated());
        mvc.perform(delete("/api/v1/customers/del").header("X-API-Key", "test-key"))
                .andExpect(status().isNoContent());
        mvc.perform(get("/api/v1/customers/del").header("X-API-Key", "test-key"))
                .andExpect(status().isNotFound());
    }

    @Test
    void getUnknownCustomerReturns404() throws Exception {
        mvc.perform(get("/api/v1/customers/no_such").header("X-API-Key", "test-key"))
                .andExpect(status().isNotFound());
    }

    @Test
    void putWithMissingFieldReturns400() throws Exception {
        mvc.perform(put("/api/v1/customers/bad")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"displayName\":\"\",\"contactEmail\":\"\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void putWithInvalidCustomerIdReturns400() throws Exception {
        mvc.perform(put("/api/v1/customers/Bad-ID")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(BODY))
                .andExpect(status().isBadRequest());
    }
}
