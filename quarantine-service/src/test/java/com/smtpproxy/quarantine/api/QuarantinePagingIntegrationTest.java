package com.smtpproxy.quarantine.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.icegreen.greenmail.junit5.GreenMailExtension;
import com.icegreen.greenmail.util.ServerSetup;
import com.smtpproxy.common.tenant.TenantContext;
import com.smtpproxy.quarantine.multitenancy.TenantSchemaService;
import com.smtpproxy.quarantine.store.QuarantineMessageEntity;
import com.smtpproxy.quarantine.store.QuarantineMessageEntity.Status;
import com.smtpproxy.quarantine.store.QuarantineMessageRepository;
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
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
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

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The Phase 9c list contract on a 60-message fixture: default sort and size, the size cap,
 * the sort allow-list, every filter, stable order on equal timestamps, the JSON shape, and the
 * bulk release and delete endpoints.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class QuarantinePagingIntegrationTest {

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("quarantine")
            .withUsername("smtp_proxy")
            .withPassword("smtp_proxy");

    @Container
    static LocalStackContainer localstack = new LocalStackContainer(
            DockerImageName.parse("localstack/localstack:3.4"))
            .withServices(LocalStackContainer.Service.S3);

    private static final int GREENMAIL_PORT = 16582;

    @RegisterExtension
    static GreenMailExtension greenMail = new GreenMailExtension(
            new ServerSetup(GREENMAIL_PORT, "localhost", ServerSetup.PROTOCOL_SMTP));

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("quarantine.api.key", () -> "test-key");
        registry.add("quarantine.s3.bucket", () -> "test-paging");
        registry.add("quarantine.s3.region", () -> localstack.getRegion());
        registry.add("quarantine.s3.endpoint", () -> localstack.getEndpointOverride(LocalStackContainer.Service.S3).toString());
        registry.add("quarantine.relay.host", () -> "localhost");
        registry.add("quarantine.relay.port", () -> String.valueOf(GREENMAIL_PORT));
        System.setProperty("aws.accessKeyId", localstack.getAccessKey());
        System.setProperty("aws.secretAccessKey", localstack.getSecretKey());
    }

    private static final String CUSTOMER = "paging_cust";
    private static final Instant BASE = Instant.parse("2026-11-01T00:00:00Z");
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Autowired MockMvc mvc;
    @Autowired TenantSchemaService tenantSchemaService;
    @Autowired QuarantineMessageRepository repo;

    /** The 60 fixture rows, as stored. */
    private List<QuarantineMessageEntity> fixture;

    @BeforeEach
    void setup() throws Exception {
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
            s3.createBucket(CreateBucketRequest.builder().bucket("test-paging").build());
        } catch (Exception ignored) {
            // exists from an earlier test
        }
        mvc.perform(post("/admin/v1/tenants/{id}", CUSTOMER).header("X-API-Key", "test-key"))
                .andExpect(status().isCreated());
        fixture = insertFixture();
    }

    /**
     * 60 messages. i = 0..59, received BASE + i minutes, except rows 40..49 which all share one
     * timestamp (for the tie-breaker). Every 10th row is RELEASED; odd rows are OUTBOUND, rows
     * divisible by 4 have no direction (stored before it was recorded), the rest INBOUND.
     */
    private List<QuarantineMessageEntity> insertFixture() {
        List<QuarantineMessageEntity> rows = new ArrayList<>();
        for (int i = 0; i < 60; i++) {
            var e = new QuarantineMessageEntity();
            e.setId(UUID.randomUUID());
            e.setCustomerId(CUSTOMER);
            e.setSender(i % 3 == 0 ? "Alerts@Bank.example" : "user" + i + "@sender.example");
            e.setRecipients("inbox" + (i % 5) + "@acme.example,archive@acme.example");
            e.setSubject(i == 7 ? "Invoice 100%_off" : "Subject " + i);
            e.setSizeBytes(1000 + i);
            e.setScanResultsJson("[]");
            e.setMatchedRule(i % 2 == 0 ? "block-malware" : "pii-quarantine");
            e.setDirection(i % 2 == 1 ? "OUTBOUND" : i % 4 == 0 ? null : "INBOUND");
            e.setStatus(i % 10 == 0 ? Status.RELEASED : Status.HELD);
            e.setStorageKey(CUSTOMER + "/fixture-" + i);
            Instant received = i >= 40 && i < 50 ? BASE.plus(40, ChronoUnit.MINUTES) : BASE.plus(i, ChronoUnit.MINUTES);
            e.setReceivedAt(received);
            e.setExpiresAt(received.plus(30, ChronoUnit.DAYS));
            rows.add(e);
        }
        TenantContext.set(CUSTOMER);
        try {
            return repo.saveAll(rows);
        } finally {
            TenantContext.clear();
        }
    }

    private MockHttpServletRequestBuilder list() {
        return get("/api/v1/quarantine/{id}", CUSTOMER).header("X-API-Key", "test-key");
    }

    private JsonNode json(MockHttpServletRequestBuilder req) throws Exception {
        return JSON.readTree(mvc.perform(req).andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
    }

    private static List<String> ids(JsonNode page) {
        List<String> out = new ArrayList<>();
        page.get("content").forEach(n -> out.add(n.get("id").asText()));
        return out;
    }

    private long heldCount(java.util.function.Predicate<QuarantineMessageEntity> p) {
        return fixture.stream().filter(e -> e.getStatus() == Status.HELD).filter(p).count();
    }

    @Test
    void defaultsToHeldNewestFirstTwentyFivePerPage() throws Exception {
        mvc.perform(list())
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content", hasSize(25)))
                .andExpect(jsonPath("$.page.size").value(25))
                .andExpect(jsonPath("$.page.number").value(0))
                .andExpect(jsonPath("$.page.totalElements").value(54))   // 6 of 60 are RELEASED
                .andExpect(jsonPath("$.page.totalPages").value(3))
                .andExpect(jsonPath("$.content[0].subject").value("Subject 59"))
                // Spring's unstable PageImpl fields are gone.
                .andExpect(jsonPath("$.pageable").doesNotExist())
                .andExpect(jsonPath("$.totalElements").doesNotExist());

        JsonNode last = json(list().param("page", "2"));
        assertThat(last.get("content")).hasSize(4);
        assertThat(last.get("content").get(3).get("subject").asText()).isEqualTo("Subject 1");
    }

    @Test
    void sizeIsCappedAtOneHundred() throws Exception {
        mvc.perform(list().param("size", "1000").param("status", "HELD"))
                .andExpect(jsonPath("$.page.size").value(100))
                .andExpect(jsonPath("$.content", hasSize(54)));
    }

    @Test
    void unknownSortFieldIs400() throws Exception {
        mvc.perform(list().param("sort", "storageKey"))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.detail", containsString("Cannot sort by 'storageKey'")));
        mvc.perform(list().param("sort", "receivedAt,asc").param("sort", "customerId,desc"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void sortsByAllowListedFields() throws Exception {
        JsonNode bySize = json(list().param("sort", "sizeBytes,asc").param("size", "3"));
        assertThat(bySize.get("content").findValuesAsText("sizeBytes")).containsExactly("1001", "1002", "1003");
        JsonNode bySender = json(list().param("sort", "sender,desc").param("size", "1"));
        assertThat(bySender.get("content").get(0).get("sender").asText()).isEqualTo("user8@sender.example");
        json(list().param("sort", "expiresAt,desc"));
        json(list().param("sort", "matchedRule"));
    }

    @Test
    void equalTimestampsPageInAStableOrder() throws Exception {
        // Rows 40..49 share a receivedAt; 40 is RELEASED, so 9 HELD rows tie. Walk every page of 4.
        List<String> walked = new ArrayList<>();
        for (int page = 0; page < 14; page++) {
            walked.addAll(ids(json(list().param("size", "4").param("page", Integer.toString(page)))));
        }
        assertThat(walked).hasSize(54).doesNotHaveDuplicates();

        List<String> tied = fixture.stream()
                .filter(e -> e.getStatus() == Status.HELD && e.getReceivedAt().equals(BASE.plus(40, ChronoUnit.MINUTES)))
                .map(e -> e.getId().toString())
                .sorted(Comparator.reverseOrder())   // id desc, as the default sort's tie-breaker
                .toList();
        int start = walked.indexOf(tied.get(0));
        assertThat(walked.subList(start, start + tied.size())).containsExactlyElementsOf(tied);
    }

    @Test
    void filtersCombineWithAnd() throws Exception {
        assertThat(json(list().param("status", "RELEASED")).get("page").get("totalElements").asLong()).isEqualTo(6);
        mvc.perform(list().param("status", "BOGUS")).andExpect(status().isBadRequest());

        JsonNode window = json(list().param("from", BASE.plus(10, ChronoUnit.MINUTES).toString())
                .param("to", BASE.plus(20, ChronoUnit.MINUTES).toString()).param("size", "100"));
        assertThat(window.get("page").get("totalElements").asLong()).isEqualTo(9);   // 10..19 minus RELEASED 10
        mvc.perform(list().param("from", "yesterday")).andExpect(status().isBadRequest());

        assertThat(total(list().param("sender", "alerts@BANK"))).isEqualTo(heldCount(e -> e.getSender().startsWith("Alerts")));
        assertThat(total(list().param("recipient", "inbox3@"))).isEqualTo(heldCount(e -> e.getRecipients().startsWith("inbox3@")));
        assertThat(total(list().param("rule", "pii-quarantine"))).isEqualTo(heldCount(e -> "pii-quarantine".equals(e.getMatchedRule())));
        assertThat(total(list().param("direction", "OUTBOUND"))).isEqualTo(heldCount(e -> "OUTBOUND".equals(e.getDirection())));
        // INBOUND includes rows stored before direction was recorded, as release treats them.
        assertThat(total(list().param("direction", "INBOUND"))).isEqualTo(heldCount(e -> !"OUTBOUND".equals(e.getDirection())));
        assertThat(total(list().param("direction", "ANY"))).isEqualTo(54);

        // q matches the subject, with % and _ taken literally.
        assertThat(total(list().param("q", "100%_OFF"))).isEqualTo(1);
        assertThat(total(list().param("q", "%"))).isEqualTo(1);

        // AND: OUTBOUND and from Alerts@ means i odd and divisible by 3, HELD.
        assertThat(total(list().param("direction", "OUTBOUND").param("sender", "alerts@")))
                .isEqualTo(IntStream.range(0, 60).filter(i -> i % 2 == 1 && i % 3 == 0 && i % 10 != 0).count());
    }

    private long total(MockHttpServletRequestBuilder req) throws Exception {
        return json(req).get("page").get("totalElements").asLong();
    }

    @Test
    void bulkReleaseReportsEachId() throws Exception {
        String a = ingest();
        String b = ingest();
        String released = fixture.get(0).getId().toString();   // RELEASED already
        String unknown = UUID.randomUUID().toString();

        JsonNode body = JSON.readTree(mvc.perform(post("/api/v1/quarantine/{id}/release", CUSTOMER)
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"ids\":[\"%s\",\"%s\",\"%s\",\"%s\",\"%s\"]}".formatted(a, released, unknown, b, a)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());

        JsonNode results = body.get("results");
        assertThat(results).hasSize(4);   // the repeated id is acted on once
        assertThat(results.findValuesAsText("id")).containsExactly(a, released, unknown, b);
        assertThat(results.findValuesAsText("result")).containsExactly("RELEASED", "NOT_HELD", "NOT_FOUND", "RELEASED");
        assertThat(results.findValuesAsText("status")).containsExactly("200", "409", "404", "200");
        assertThat(greenMail.getReceivedMessages()).hasSize(2);
    }

    @Test
    void bulkDeleteAndLimits() throws Exception {
        List<String> some = fixture.subList(1, 4).stream().map(e -> e.getId().toString()).toList();
        mvc.perform(post("/api/v1/quarantine/{id}/delete", CUSTOMER)
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(JSON.writeValueAsString(java.util.Map.of("ids", some))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.results[*].result").value(org.hamcrest.Matchers.everyItem(
                        org.hamcrest.Matchers.equalTo("DELETED"))));
        assertThat(total(list())).isEqualTo(51);

        List<String> tooMany = IntStream.range(0, 101).mapToObj(i -> UUID.randomUUID().toString()).toList();
        mvc.perform(post("/api/v1/quarantine/{id}/delete", CUSTOMER)
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(JSON.writeValueAsString(java.util.Map.of("ids", tooMany))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detail", containsString("at most 100")));
        mvc.perform(post("/api/v1/quarantine/{id}/release", CUSTOMER)
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"ids\":[]}"))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/api/v1/quarantine/{id}/release", CUSTOMER)
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"ids\":[\"not-a-uuid\"]}"))
                .andExpect(status().isBadRequest());
        // Another tenant's ids are just not found.
        mvc.perform(post("/admin/v1/tenants/{id}", "other_cust").header("X-API-Key", "test-key"))
                .andExpect(status().isCreated());
        mvc.perform(post("/api/v1/quarantine/{id}/delete", "other_cust")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(JSON.writeValueAsString(java.util.Map.of("ids", List.of(some.get(0))))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.results[0].result").value("NOT_FOUND"));
    }

    @Test
    void bulkCallsAreRateLimitedPerTenant() throws Exception {
        mvc.perform(post("/admin/v1/tenants/{id}", "busy_cust").header("X-API-Key", "test-key"))
                .andExpect(status().isCreated());
        String body = JSON.writeValueAsString(java.util.Map.of("ids", List.of(UUID.randomUUID().toString())));
        // Default budget: 10 a minute, release and delete together.
        for (int i = 0; i < 10; i++) {
            mvc.perform(post("/api/v1/quarantine/{id}/" + (i % 2 == 0 ? "delete" : "release"), "busy_cust")
                            .header("X-API-Key", "test-key")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(body))
                    .andExpect(status().isOk());
        }
        mvc.perform(post("/api/v1/quarantine/{id}/release", "busy_cust")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string("Retry-After", org.hamcrest.Matchers.matchesPattern("[1-6]")))
                .andExpect(jsonPath("$.detail", containsString("Too many bulk")));
    }

    private String ingest() throws Exception {
        String raw = "From: s@example.com\r\nTo: r@example.com\r\nSubject: Bulk\r\n\r\nHi\r\n";
        String body = """
                {"sender":"s@example.com","recipients":["r@example.com"],"subject":"Bulk",
                 "matchedRule":"bulk","rawMessageBase64":"%s"}
                """.formatted(Base64.getEncoder().encodeToString(raw.getBytes()));
        String resp = mvc.perform(post("/api/v1/quarantine/{id}", CUSTOMER)
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return JSON.readTree(resp).get("id").asText();
    }
}
