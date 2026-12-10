package com.smtpproxy.quarantine.release;

import com.fasterxml.jackson.databind.json.JsonMapper;
import com.icegreen.greenmail.junit5.GreenMailExtension;
import com.icegreen.greenmail.util.ServerSetup;
import com.smtpproxy.quarantine.multitenancy.TenantSchemaService;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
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

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Phase 8d: a release goes to the relay in the tenant's policy, read from the management API,
 * not to the service-wide {@code QUARANTINE_RELAY_*} host.
 *
 * <pre>
 *   release → [stub management API: tenant policy] → relay → [GreenMail "tenant MTA"]
 *                                                   (not)   [GreenMail "env relay"]
 * </pre>
 */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class QuarantineReleaseRoutingIntegrationTest {

    private static final int ENV_RELAY_PORT = 16590;
    private static final int TENANT_MTA_PORT = 16591;
    private static final String KEY = "test-key";

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("quarantine")
            .withUsername("smtp_proxy")
            .withPassword("smtp_proxy");

    @Container
    static LocalStackContainer localstack = new LocalStackContainer(
            DockerImageName.parse("localstack/localstack:3.4"))
            .withServices(LocalStackContainer.Service.S3);

    @RegisterExtension
    static GreenMailExtension envRelay = new GreenMailExtension(
            new ServerSetup(ENV_RELAY_PORT, "localhost", ServerSetup.PROTOCOL_SMTP));

    @RegisterExtension
    static GreenMailExtension tenantMta = new GreenMailExtension(
            new ServerSetup(TENANT_MTA_PORT, "localhost", ServerSetup.PROTOCOL_SMTP));

    /** customerId → HTTP status the stub API answers with (200 serves the policy). */
    static final Map<String, Integer> apiStatus = new ConcurrentHashMap<>();
    static final Map<String, String> seenReaderKey = new ConcurrentHashMap<>();
    static final HttpServer managementApi = startManagementApi();

    static HttpServer startManagementApi() {
        try {
            HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            s.createContext("/api/v1/policies/", ex -> {
                String customerId = ex.getRequestURI().getPath().substring("/api/v1/policies/".length());
                seenReaderKey.put(customerId, String.valueOf(ex.getRequestHeaders().getFirst("X-API-Key")));
                int code = apiStatus.getOrDefault(customerId, 404);
                if (code == 200) {
                    byte[] b = ("customerId: " + customerId + "\nversion: 1\nrelay:\n"
                            + "  upstreamHost: localhost\n  upstreamPort: " + TENANT_MTA_PORT + "\n")
                            .getBytes(StandardCharsets.UTF_8);
                    ex.getResponseHeaders().add("Content-Type", "application/yaml");
                    ex.sendResponseHeaders(200, b.length);
                    ex.getResponseBody().write(b);
                } else {
                    ex.sendResponseHeaders(code, -1);
                }
                ex.close();
            });
            s.start();
            return s;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @AfterAll
    static void stopManagementApi() {
        managementApi.stop(0);
    }

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("quarantine.api.key", () -> KEY);
        registry.add("quarantine.s3.bucket", () -> "routing-quarantine");
        registry.add("quarantine.s3.region", () -> localstack.getRegion());
        registry.add("quarantine.s3.endpoint", () -> localstack.getEndpointOverride(LocalStackContainer.Service.S3).toString());
        registry.add("quarantine.relay.host", () -> "localhost");
        registry.add("quarantine.relay.port", () -> String.valueOf(ENV_RELAY_PORT));
        registry.add("quarantine.policy.api-url",
                () -> "http://127.0.0.1:" + managementApi.getAddress().getPort());
        registry.add("quarantine.policy.api-key", () -> "reader-key");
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
        apiStatus.clear();
        try (S3Client s3 = S3Client.builder()
                .region(Region.of(localstack.getRegion()))
                .endpointOverride(localstack.getEndpointOverride(LocalStackContainer.Service.S3))
                .credentialsProvider(StaticCredentialsProvider.create(
                        AwsBasicCredentials.create(localstack.getAccessKey(), localstack.getSecretKey())))
                .forcePathStyle(true)
                .build()) {
            s3.createBucket(CreateBucketRequest.builder().bucket("routing-quarantine").build());
        } catch (Exception ignored) {
            // already exists
        }
    }

    @Test
    void releaseGoesToTheTenantPolicyRelay() throws Exception {
        apiStatus.put("routed", 200);
        String id = quarantine("routed");

        mvc.perform(post("/api/v1/quarantine/routed/{id}/release", id).header("X-API-Key", KEY))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("RELEASED"));

        assertThat(tenantMta.waitForIncomingEmail(5_000, 1)).isTrue();
        assertThat(tenantMta.getReceivedMessages()[0].getSubject()).isEqualTo("Held");
        assertThat(envRelay.getReceivedMessages()).isEmpty();
        assertThat(seenReaderKey.get("routed")).isEqualTo("reader-key");
    }

    @Test
    void tenantWithoutStoredPolicyUsesTheEnvRelay() throws Exception {
        apiStatus.put("nopolicy", 404);
        String id = quarantine("nopolicy");

        mvc.perform(post("/api/v1/quarantine/nopolicy/{id}/release", id).header("X-API-Key", KEY))
                .andExpect(status().isOk());

        assertThat(envRelay.waitForIncomingEmail(5_000, 1)).isTrue();
        assertThat(tenantMta.getReceivedMessages()).isEmpty();
    }

    @Test
    void managementApiFailureKeepsTheMessageHeld() throws Exception {
        apiStatus.put("apidown", 500);
        String id = quarantine("apidown");

        mvc.perform(post("/api/v1/quarantine/apidown/{id}/release", id).header("X-API-Key", KEY))
                .andExpect(status().isServiceUnavailable());
        mvc.perform(get("/api/v1/quarantine/apidown/{id}", id).header("X-API-Key", KEY))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("HELD"));
        assertThat(envRelay.getReceivedMessages()).isEmpty();
        assertThat(tenantMta.getReceivedMessages()).isEmpty();

        // The API recovers: the same message can now be released.
        apiStatus.put("apidown", 200);
        mvc.perform(post("/api/v1/quarantine/apidown/{id}/release", id).header("X-API-Key", KEY))
                .andExpect(status().isOk());
        assertThat(tenantMta.waitForIncomingEmail(5_000, 1)).isTrue();
    }

    private String quarantine(String customerId) throws Exception {
        mvc.perform(post("/admin/v1/tenants/{id}", customerId).header("X-API-Key", KEY))
                .andExpect(status().isCreated());
        String raw = "From: s@internet.test\r\nTo: a@acme.test\r\nSubject: Held\r\n\r\nbody\r\n";
        String body = """
                {"sender": "s@internet.test", "recipients": ["a@acme.test"], "subject": "Held",
                 "matchedRule": "r", "scanResultsJson": "[]", "sizeBytes": %d,
                 "rawMessageBase64": "%s", "direction": "INBOUND"}
                """.formatted(raw.length(), Base64.getEncoder().encodeToString(raw.getBytes(StandardCharsets.UTF_8)));
        String resp = mvc.perform(post("/api/v1/quarantine/{id}", customerId).header("X-API-Key", KEY)
                        .contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return JsonMapper.builder().build().readTree(resp).get("id").asText();
    }
}
