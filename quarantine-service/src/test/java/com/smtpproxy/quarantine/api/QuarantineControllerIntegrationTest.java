package com.smtpproxy.quarantine.api;

import com.icegreen.greenmail.junit5.GreenMailExtension;
import com.icegreen.greenmail.util.ServerSetup;
import com.smtpproxy.quarantine.multitenancy.TenantSchemaService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.containers.localstack.LocalStackContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.CreateBucketRequest;

import java.util.Base64;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * End-to-end integration test for the quarantine API: ingest → list → get → release → delete.
 * Uses real Postgres, real S3 (LocalStack), and GreenMail as the SMTP relay for release.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class QuarantineControllerIntegrationTest {

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("quarantine")
            .withUsername("smtp_proxy")
            .withPassword("smtp_proxy");

    @Container
    static LocalStackContainer localstack = new LocalStackContainer(
            DockerImageName.parse("localstack/localstack:3.4"))
            .withServices(LocalStackContainer.Service.S3);

    private static final int GREENMAIL_PORT = 16580;

    @RegisterExtension
    static GreenMailExtension greenMail = new GreenMailExtension(
            new ServerSetup(GREENMAIL_PORT, "localhost", ServerSetup.PROTOCOL_SMTP));

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("quarantine.api.key", () -> "test-key");
        registry.add("quarantine.s3.bucket", () -> "test-quarantine");
        registry.add("quarantine.s3.region", () -> localstack.getRegion());
        registry.add("quarantine.s3.endpoint", () -> localstack.getEndpointOverride(LocalStackContainer.Service.S3).toString());
        registry.add("quarantine.retention.days", () -> "30");
        registry.add("quarantine.relay.hostname", () -> "test-relay");
        registry.add("quarantine.relay.host", () -> "localhost");
        registry.add("quarantine.relay.port", () -> String.valueOf(GREENMAIL_PORT));
        // The SDK's DefaultCredentialsProvider ignores Spring properties; set JVM system
        // properties so the test never falls through to ~/.aws or IMDS (absent in CI).
        System.setProperty("aws.accessKeyId", localstack.getAccessKey());
        System.setProperty("aws.secretAccessKey", localstack.getSecretKey());
    }

    @Autowired MockMvc mvc;
    @Autowired TenantSchemaService tenantSchemaService;

    @BeforeEach
    void setup() {
        for (String s : tenantSchemaService.listExistingTenantSchemas()) {
            tenantSchemaService.dropSchema(s.substring("tenant_".length()));
        }
        S3Client s3 = S3Client.builder()
                .region(Region.of(localstack.getRegion()))
                .endpointOverride(localstack.getEndpointOverride(LocalStackContainer.Service.S3))
                .credentialsProvider(StaticCredentialsProvider.create(
                        AwsBasicCredentials.create(localstack.getAccessKey(), localstack.getSecretKey())))
                .forcePathStyle(true)
                .build();
        try {
            s3.createBucket(CreateBucketRequest.builder().bucket("test-quarantine").build());
        } catch (Exception ignored) {
            // bucket may already exist across test runs
        }
    }

    private void provisionTenant(String customerId) throws Exception {
        mvc.perform(post("/admin/v1/tenants/{id}", customerId)
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isCreated());
    }

    private static final String RAW_MSG =
            "From: sender@example.com\r\nTo: test@example.com\r\nSubject: Test\r\n\r\nHello world\r\n";

    private String ingestBody() {
        return """
                {
                  "sender": "sender@example.com",
                  "recipients": ["test@example.com"],
                  "subject": "Test quarantine",
                  "matchedRule": "test-rule",
                  "scanResultsJson": "[]",
                  "sizeBytes": %d,
                  "rawMessageBase64": "%s",
                  "retentionSeconds": 86400
                }
                """.formatted(RAW_MSG.length(),
                Base64.getEncoder().encodeToString(RAW_MSG.getBytes()));
    }

    @Test
    void ingestListGetReleaseDelete() throws Exception {
        provisionTenant("e2e_cust");

        // 1. Ingest
        String responseBody = mvc.perform(post("/api/v1/quarantine/e2e_cust")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(ingestBody()))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.id").isNotEmpty())
                .andExpect(jsonPath("$.status").value("HELD"))
                .andExpect(jsonPath("$.customerId").value("e2e_cust"))
                .andReturn().getResponse().getContentAsString();

        String id = com.fasterxml.jackson.databind.json.JsonMapper.builder().build()
                .readTree(responseBody).get("id").asText();

        // 2. List — 1 HELD message
        mvc.perform(get("/api/v1/quarantine/e2e_cust").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content", hasSize(1)))
                .andExpect(jsonPath("$.content[0].id").value(id));

        // 3. Get single
        mvc.perform(get("/api/v1/quarantine/e2e_cust/" + id).header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.matchedRule").value("test-rule"));

        // 4. Release — re-injects to GreenMail
        mvc.perform(post("/api/v1/quarantine/e2e_cust/" + id + "/release")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("RELEASED"));

        // 5. Delete — 204
        mvc.perform(delete("/api/v1/quarantine/e2e_cust/" + id)
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isNoContent());

        // 6. List is now empty
        mvc.perform(get("/api/v1/quarantine/e2e_cust").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.page.totalElements").value(0));
    }

    @Test
    void releaseAlreadyReleasedReturns409() throws Exception {
        provisionTenant("cust_409");
        String responseBody = mvc.perform(post("/api/v1/quarantine/cust_409")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(ingestBody()))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();

        String id = com.fasterxml.jackson.databind.json.JsonMapper.builder().build()
                .readTree(responseBody).get("id").asText();

        mvc.perform(post("/api/v1/quarantine/cust_409/" + id + "/release")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk());

        mvc.perform(post("/api/v1/quarantine/cust_409/" + id + "/release")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isConflict());
    }

    @Test
    void getUnknownReturns404() throws Exception {
        provisionTenant("any_cust");
        mvc.perform(get("/api/v1/quarantine/any_cust/00000000-0000-0000-0000-000000000000")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isNotFound());
    }

    @Test
    void ingestWithMissingFieldsReturns400() throws Exception {
        provisionTenant("c_x");
        mvc.perform(post("/api/v1/quarantine/c_x")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void ingestWithInvalidCustomerIdReturns400() throws Exception {
        mvc.perform(post("/api/v1/quarantine/Bad-ID")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(ingestBody()))
                .andExpect(status().isBadRequest());
    }

    @Test
    void missingApiKeyReturns403() throws Exception {
        mvc.perform(get("/api/v1/quarantine/any_cust"))
                .andExpect(result -> {
                    int s = result.getResponse().getStatus();
                    if (s != 401 && s != 403) {
                        throw new AssertionError("expected 401/403 but got " + s);
                    }
                });
    }

    @Test
    void headersAreReturnedUnfoldedWithoutTheBody() throws Exception {
        provisionTenant("hdr_cust");
        provisionTenant("hdr_other");
        String raw = "From: sender@example.com\r\n"
                + "Subject: =?UTF-8?B?w6l0w6k=?= and a\r\n\tfolded line\r\n"
                + "Received: from a\r\n"
                + "Received: from b\r\n"
                + "\r\nSecret body: do not show\r\n";
        String id = ingest("hdr_cust", raw);

        mvc.perform(get("/api/v1/quarantine/hdr_cust/{id}/headers", id).header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(id))
                .andExpect(jsonPath("$.truncated").value(false))
                .andExpect(jsonPath("$.headers", hasSize(4)))
                .andExpect(jsonPath("$.headers[0].name").value("From"))
                .andExpect(jsonPath("$.headers[1].value").value("=?UTF-8?B?w6l0w6k=?= and a\tfolded line"))
                .andExpect(jsonPath("$.headers[3].value").value("from b"))
                .andExpect(content().string(not(containsString("Secret body"))));

        // Another tenant's path, an unknown id, and a deleted message.
        mvc.perform(get("/api/v1/quarantine/hdr_other/{id}/headers", id).header("X-API-Key", "test-key"))
                .andExpect(status().isNotFound());
        mvc.perform(get("/api/v1/quarantine/hdr_cust/{id}/headers", java.util.UUID.randomUUID())
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isNotFound());
        mvc.perform(delete("/api/v1/quarantine/hdr_cust/" + id).header("X-API-Key", "test-key"))
                .andExpect(status().isNoContent());
        mvc.perform(get("/api/v1/quarantine/hdr_cust/{id}/headers", id).header("X-API-Key", "test-key"))
                .andExpect(status().isGone());
    }

    @Test
    void headersOfAHugeMessageAreReadFromItsStartOnly() throws Exception {
        provisionTenant("hdr_big");
        // 2 MB body: only the first 64 KiB is fetched, which still holds the whole header.
        String raw = "Subject: big\r\nX-Test: 1\r\n\r\n" + "x".repeat(2 * 1024 * 1024);
        String id = ingest("hdr_big", raw);
        mvc.perform(get("/api/v1/quarantine/hdr_big/{id}/headers", id).header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.headers", hasSize(2)))
                .andExpect(jsonPath("$.truncated").value(false));

        // A header section longer than 64 KiB is cut at the last whole line.
        String longHeaders = "X-Pad: " + "y".repeat(1000) + "\r\n";
        String id2 = ingest("hdr_big", longHeaders.repeat(100) + "\r\nbody");
        mvc.perform(get("/api/v1/quarantine/hdr_big/{id}/headers", id2).header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.truncated").value(true))
                .andExpect(jsonPath("$.headers", hasSize(64)))
                .andExpect(jsonPath("$.headers[63].value").value("y".repeat(1000)));
    }

    @Test
    void subjectIsReadFromTheMessageWhenTheRequestHasNone() throws Exception {
        provisionTenant("subj_cust");
        String raw = "From: s@example.com\r\nSubject: Quarterly\r\n report\r\n\r\nSubject: not this\r\n";
        String body = """
                {"sender":"s@example.com","recipients":["r@example.com"],"rawMessageBase64":"%s"}
                """.formatted(Base64.getEncoder().encodeToString(raw.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        mvc.perform(post("/api/v1/quarantine/subj_cust")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.subject").value("Quarterly report"));

        // A subject the producer sends still wins, and search finds both.
        ingest("subj_cust", "Subject: ignored\r\n\r\nx");
        mvc.perform(get("/api/v1/quarantine/subj_cust").param("q", "quarterly").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content", hasSize(1)))
                .andExpect(jsonPath("$.content[0].subject").value("Quarterly report"));
        mvc.perform(get("/api/v1/quarantine/subj_cust").param("q", "ignored").header("X-API-Key", "test-key"))
                .andExpect(jsonPath("$.content", hasSize(0)));
    }

    private String ingest(String customerId, String raw) throws Exception {
        String body = """
                {"sender":"s@example.com","recipients":["r@example.com"],"subject":"t",
                 "rawMessageBase64":"%s"}
                """.formatted(Base64.getEncoder().encodeToString(raw.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        String res = mvc.perform(post("/api/v1/quarantine/" + customerId)
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return com.fasterxml.jackson.databind.json.JsonMapper.builder().build().readTree(res).get("id").asText();
    }
}
