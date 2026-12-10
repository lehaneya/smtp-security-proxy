package com.smtpproxy.quarantine.multitenancy;

import static org.assertj.core.api.Assertions.assertThat;

import com.smtpproxy.common.tenant.TenantContext;
import com.smtpproxy.quarantine.store.QuarantineMessageEntity;
import com.smtpproxy.quarantine.store.QuarantineMessageEntity.Status;
import com.smtpproxy.quarantine.store.QuarantineMessageRepository;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.containers.localstack.LocalStackContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;

@SpringBootTest
@Testcontainers
class MultiTenancyIsolationTest {

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("quarantine")
            .withUsername("smtp_proxy")
            .withPassword("smtp_proxy");

    @Container
    static LocalStackContainer localstack = new LocalStackContainer(
            DockerImageName.parse("localstack/localstack:3.4"))
            .withServices(LocalStackContainer.Service.S3);

    @DynamicPropertySource
    static void datasource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("quarantine.api.key", () -> "test-key");
        registry.add("quarantine.s3.bucket", () -> "test-quarantine");
        registry.add("quarantine.s3.region", () -> localstack.getRegion());
        registry.add("quarantine.s3.endpoint", () -> localstack.getEndpointOverride(LocalStackContainer.Service.S3).toString());
        // The SDK's DefaultCredentialsProvider ignores Spring properties; set JVM system
        // properties so the test never falls through to ~/.aws or IMDS (absent in CI).
        System.setProperty("aws.accessKeyId", localstack.getAccessKey());
        System.setProperty("aws.secretAccessKey", localstack.getSecretKey());
    }

    @Autowired QuarantineMessageRepository repo;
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
            QuarantineMessageEntity m = new QuarantineMessageEntity();
            m.setId(UUID.randomUUID());
            m.setCustomerId("alpha");
            m.setSender("a@example.com");
            m.setRecipients("r@example.com");
            m.setSubject("subject");
            m.setSizeBytes(10);
            m.setScanResultsJson("[]");
            m.setStatus(Status.HELD);
            m.setStorageKey("alpha/key");
            m.setReceivedAt(Instant.now());
            m.setExpiresAt(Instant.now().plusSeconds(3600));
            repo.save(m);
            return null;
        });

        TenantContext.callAs("beta", () -> {
            assertThat(repo.count()).isZero();
            return null;
        });

        TenantContext.callAs("alpha", () -> {
            assertThat(repo.count()).isEqualTo(1L);
            return null;
        });
    }
}
