package com.smtpproxy.management.multitenancy;

import static org.assertj.core.api.Assertions.assertThat;

import com.smtpproxy.common.tenant.TenantContext;
import com.smtpproxy.management.policy.CustomerPolicyEntity;
import com.smtpproxy.management.policy.CustomerPolicyRepository;
import java.time.Instant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * Cross-tenant isolation contract: a row written under tenant A must not be visible
 * to a query running with tenant B's context.
 */
@SpringBootTest
@Testcontainers
class MultiTenancyIsolationTest {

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

    @Autowired CustomerPolicyRepository policyRepo;
    @Autowired TenantSchemaService tenantSchemaService;

    @BeforeEach
    void setupTenants() {
        for (String s : tenantSchemaService.listExistingTenantSchemas()) {
            tenantSchemaService.dropSchema(s.substring("tenant_".length()));
        }
        tenantSchemaService.createSchema("alpha");
        tenantSchemaService.createSchema("beta");
    }

    @AfterEach
    void clearContext() {
        TenantContext.clear();
    }

    @Test
    void rowWrittenInOneTenantIsInvisibleInAnother() throws Exception {
        TenantContext.callAs("alpha", () -> {
            policyRepo.save(new CustomerPolicyEntity(
                    "alpha", 1L, "etag-alpha", "application/yaml", "body-alpha", Instant.now()));
            return null;
        });

        TenantContext.callAs("beta", () -> {
            assertThat(policyRepo.findById("alpha")).isEmpty();
            assertThat(policyRepo.count()).isZero();
            return null;
        });

        TenantContext.callAs("alpha", () -> {
            assertThat(policyRepo.findById("alpha")).isPresent();
            return null;
        });
    }

    @Test
    void droppingTenantRemovesRows() throws Exception {
        TenantContext.callAs("alpha", () -> {
            policyRepo.save(new CustomerPolicyEntity(
                    "alpha", 1L, "etag", "application/yaml", "body", Instant.now()));
            return null;
        });
        tenantSchemaService.dropSchema("alpha");
        tenantSchemaService.createSchema("alpha");
        TenantContext.callAs("alpha", () -> {
            assertThat(policyRepo.count()).isZero();
            return null;
        });
    }
}
