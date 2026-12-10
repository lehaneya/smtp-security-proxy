package com.smtpproxy.management.policy;

import com.smtpproxy.common.tenant.TenantContext;
import com.smtpproxy.management.apikey.TenantApiKeyService;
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
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class PolicyControllerIntegrationTest {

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
    @Autowired CustomerRepository customerRepo;
    @Autowired TenantSchemaService tenantSchemaService;
    @Autowired CustomerPolicyVersionRepository versionRepo;
    @Autowired TenantApiKeyService tenantKeys;

    @BeforeEach
    void cleanDatabase() throws Exception {
        for (String schema : tenantSchemaService.listExistingTenantSchemas()) {
            tenantSchemaService.dropSchema(schema.substring("tenant_".length()));
        }
        customerRepo.deleteAll();
    }

    private static final String CUSTOMER_BODY = """
            {"displayName":"Test Tenant","contactEmail":"ops@example.com"}
            """;

    private void provisionCustomer(String customerId) throws Exception {
        mvc.perform(put("/api/v1/customers/{id}", customerId)
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(CUSTOMER_BODY))
                .andExpect(status().isCreated());
    }

    /** A valid YAML policy for {@code customerId}; the API rejects a body naming another customer. */
    private static String yaml(String customerId) {
        return """
                # comments survive the round trip
                customerId: %s
                version: 1
                rules:
                  - name: block-malware
                    condition: MALWARE_FOUND
                    action: REJECT
                """.formatted(customerId);
    }

    @Test
    void putThenGetReturnsBody() throws Exception {
        provisionCustomer("cust_1");
        mvc.perform(put("/api/v1/policies/cust_1")
                        .header("X-API-Key", "test-key")
                        .contentType("application/yaml")
                        .content(yaml("cust_1")))
                .andExpect(status().isOk())
                .andExpect(header().exists("ETag"))
                .andExpect(header().string("X-Policy-Version", "1"));

        mvc.perform(get("/api/v1/policies/cust_1").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(content().string(yaml("cust_1")));
    }

    @Test
    void ifNoneMatchReturns304WhenETagMatches() throws Exception {
        provisionCustomer("cust_2");
        mvc.perform(put("/api/v1/policies/cust_2")
                        .header("X-API-Key", "test-key")
                        .contentType("application/yaml")
                        .content(yaml("cust_2")))
                .andExpect(status().isOk());

        String etag = mvc.perform(get("/api/v1/policies/cust_2").header("X-API-Key", "test-key"))
                .andReturn().getResponse().getHeader("ETag");

        mvc.perform(get("/api/v1/policies/cust_2")
                        .header("X-API-Key", "test-key")
                        .header("If-None-Match", etag))
                .andExpect(status().isNotModified());
    }

    @Test
    void putBumpsVersion() throws Exception {
        provisionCustomer("cust_3");
        mvc.perform(put("/api/v1/policies/cust_3")
                        .header("X-API-Key", "test-key")
                        .contentType("application/yaml").content(yaml("cust_3")))
                .andExpect(header().string("X-Policy-Version", "1"));
        mvc.perform(put("/api/v1/policies/cust_3")
                        .header("X-API-Key", "test-key")
                        .contentType("application/yaml").content(yaml("cust_3") + "\n# tweak"))
                .andExpect(header().string("X-Policy-Version", "2"));
    }

    @Test
    void versionsEndpointTracksHistory() throws Exception {
        provisionCustomer("cust_v");
        mvc.perform(put("/api/v1/policies/cust_v")
                        .header("X-API-Key", "test-key")
                        .contentType("application/yaml").content(yaml("cust_v")))
                .andExpect(status().isOk());
        mvc.perform(put("/api/v1/policies/cust_v")
                        .header("X-API-Key", "test-key")
                        .contentType("application/yaml").content(yaml("cust_v") + "\n# v2"))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/policies/cust_v/versions").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content", hasSize(2)))
                .andExpect(jsonPath("$.content[0].version").value(2))
                .andExpect(jsonPath("$.content[1].version").value(1));
    }

    @Test
    void versionsReturns404ForUnknownCustomer() throws Exception {
        provisionCustomer("known");
        mvc.perform(get("/api/v1/policies/no_such/versions").header("X-API-Key", "test-key"))
                .andExpect(status().isNotFound());
    }

    @Test
    void deleteRemovesPolicy() throws Exception {
        provisionCustomer("cust_4");
        mvc.perform(put("/api/v1/policies/cust_4")
                        .header("X-API-Key", "test-key")
                        .contentType("application/yaml").content(yaml("cust_4")))
                .andExpect(status().isOk());
        mvc.perform(delete("/api/v1/policies/cust_4").header("X-API-Key", "test-key"))
                .andExpect(status().isNoContent());
        mvc.perform(get("/api/v1/policies/cust_4").header("X-API-Key", "test-key"))
                .andExpect(status().isNotFound());
    }

    @Test
    void putRejectsMalformedYaml() throws Exception {
        provisionCustomer("cust_bad");
        mvc.perform(put("/api/v1/policies/cust_bad")
                        .header("X-API-Key", "test-key")
                        .contentType("application/yaml")
                        .content("customerId: [this is not valid"))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(containsString("Invalid policy")));
        mvc.perform(get("/api/v1/policies/cust_bad").header("X-API-Key", "test-key"))
                .andExpect(status().isNotFound());
    }

    @Test
    void putRejectsInvalidRelayBlock() throws Exception {
        provisionCustomer("cust_relay");
        mvc.perform(put("/api/v1/policies/cust_relay")
                        .header("X-API-Key", "test-key")
                        .contentType("application/yaml")
                        .content("""
                                customerId: cust_relay
                                relay: { upstreamHost: mx.example.com, upstreamPort: 70000 }
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(containsString("upstreamPort out of range")));
    }

    @Test
    void putRejectsCustomerIdMismatch() throws Exception {
        provisionCustomer("cust_a");
        mvc.perform(put("/api/v1/policies/cust_a")
                        .header("X-API-Key", "test-key")
                        .contentType("application/yaml")
                        .content(yaml("cust_b")))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(containsString("does not match")));
    }

    @Test
    void putRejectsMissingCustomerId() throws Exception {
        provisionCustomer("cust_none");
        mvc.perform(put("/api/v1/policies/cust_none")
                        .header("X-API-Key", "test-key")
                        .contentType("application/yaml")
                        .content("version: 1\n"))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(containsString("customerId is required")));
    }

    @Test
    void jsonPolicyIsServedBackAsJson() throws Exception {
        provisionCustomer("cust_json");
        String json = "{\"customerId\":\"cust_json\",\"version\":1,\"rules\":[]}";
        mvc.perform(put("/api/v1/policies/cust_json")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json))
                .andExpect(status().isOk());
        mvc.perform(get("/api/v1/policies/cust_json").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Type", containsString("application/json")))
                .andExpect(content().string(json));
    }

    @Test
    void missingApiKeyReturns403() throws Exception {
        mvc.perform(get("/api/v1/policies/anything"))
                .andExpect(result -> {
                    int s = result.getResponse().getStatus();
                    if (s != 401 && s != 403) {
                        throw new AssertionError("expected 401/403 but got " + s);
                    }
                });
    }

    // ---- Phase 8e: version bodies, restore, dry-run validation, If-Match, audit actor ----

    /** PUTs {@code body} as YAML with the operator key and returns the new quoted ETag. */
    private String putYaml(String customerId, String body) throws Exception {
        return mvc.perform(put("/api/v1/policies/{id}", customerId)
                        .header("X-API-Key", "test-key")
                        .contentType("application/yaml").content(body))
                .andExpect(status().isOk())
                .andReturn().getResponse().getHeader("ETag");
    }

    @Test
    void versionEndpointServesThatVersionsFullBody() throws Exception {
        provisionCustomer("cust_vb");
        putYaml("cust_vb", yaml("cust_vb"));
        mvc.perform(put("/api/v1/policies/cust_vb").header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"customerId\":\"cust_vb\",\"version\":2}"))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/policies/cust_vb/versions/1").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Policy-Version", "1"))
                .andExpect(header().string("Content-Type", containsString("application/yaml")))
                .andExpect(header().exists("ETag"))
                .andExpect(content().string(yaml("cust_vb")));
        mvc.perform(get("/api/v1/policies/cust_vb/versions/2").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Type", containsString("application/json")));
        mvc.perform(get("/api/v1/policies/cust_vb/versions/3").header("X-API-Key", "test-key"))
                .andExpect(status().isNotFound());
    }

    @Test
    void restoreWritesTheOldBodyAsANewVersion() throws Exception {
        provisionCustomer("cust_rs");
        putYaml("cust_rs", yaml("cust_rs"));
        putYaml("cust_rs", yaml("cust_rs") + "\n# v2 broke something");

        mvc.perform(post("/api/v1/policies/cust_rs/versions/1/restore").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Policy-Version", "3"));

        mvc.perform(get("/api/v1/policies/cust_rs").header("X-API-Key", "test-key"))
                .andExpect(header().string("X-Policy-Version", "3"))
                .andExpect(header().string("Content-Type", containsString("application/yaml")))
                .andExpect(content().string(yaml("cust_rs")));
        mvc.perform(get("/api/v1/policies/cust_rs/versions").header("X-API-Key", "test-key"))
                .andExpect(jsonPath("$.content", hasSize(3)))
                .andExpect(jsonPath("$.content[0].version").value(3))
                .andExpect(jsonPath("$.content[0].restoredFrom").value(1))
                .andExpect(jsonPath("$.content[1].restoredFrom").doesNotExist());
    }

    @Test
    void restoreOfUnknownVersionIs404() throws Exception {
        provisionCustomer("cust_rs404");
        putYaml("cust_rs404", yaml("cust_rs404"));
        mvc.perform(post("/api/v1/policies/cust_rs404/versions/9/restore").header("X-API-Key", "test-key"))
                .andExpect(status().isNotFound());
    }

    @Test
    void restoreOfAVersionThatNoLongerValidatesIs409AndStoresNothing() throws Exception {
        provisionCustomer("cust_stale");
        putYaml("cust_stale", yaml("cust_stale"));
        // A row from before PUT validation existed: it would not load on today's proxy.
        TenantContext.runAs("cust_stale", () -> versionRepo.save(new CustomerPolicyVersionEntity(
                "cust_stale", 0, "legacy", "application/yaml", "customerId: [broken", Instant.now(), null, null)));

        mvc.perform(post("/api/v1/policies/cust_stale/versions/0/restore").header("X-API-Key", "test-key"))
                .andExpect(status().isConflict())
                .andExpect(content().string(containsString("can no longer be restored")));
        mvc.perform(get("/api/v1/policies/cust_stale").header("X-API-Key", "test-key"))
                .andExpect(header().string("X-Policy-Version", "1"));
    }

    @Test
    void validateIsADryRun() throws Exception {
        provisionCustomer("cust_dry");
        mvc.perform(post("/api/v1/policies/cust_dry/validate").header("X-API-Key", "test-key")
                        .contentType("application/yaml").content(yaml("cust_dry")))
                .andExpect(status().isOk())
                .andExpect(content().string("OK"));
        mvc.perform(post("/api/v1/policies/cust_dry/validate").header("X-API-Key", "test-key")
                        .contentType("application/yaml").content(yaml("someone_else")))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(containsString("does not match")));
        mvc.perform(post("/api/v1/policies/cust_dry/validate").header("X-API-Key", "test-key")
                        .contentType("application/yaml"))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(containsString("Empty policy body")));

        mvc.perform(get("/api/v1/policies/cust_dry").header("X-API-Key", "test-key"))
                .andExpect(status().isNotFound());
    }

    @Test
    void putWithStaleIfMatchIs412AndKeepsTheOtherWritersChange() throws Exception {
        provisionCustomer("cust_im");
        String v1 = putYaml("cust_im", yaml("cust_im"));
        String v2 = putYaml("cust_im", yaml("cust_im") + "\n# someone else's edit");

        mvc.perform(put("/api/v1/policies/cust_im").header("X-API-Key", "test-key")
                        .header("If-Match", v1)
                        .contentType("application/yaml").content(yaml("cust_im") + "\n# my edit"))
                .andExpect(status().isPreconditionFailed())
                .andExpect(header().string("ETag", v2));
        mvc.perform(get("/api/v1/policies/cust_im").header("X-API-Key", "test-key"))
                .andExpect(content().string(containsString("someone else's edit")));

        mvc.perform(put("/api/v1/policies/cust_im").header("X-API-Key", "test-key")
                        .header("If-Match", "\"unrelated\", " + v2)
                        .contentType("application/yaml").content(yaml("cust_im") + "\n# my edit"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Policy-Version", "3"));
    }

    @Test
    void ifMatchAgainstNoStoredPolicyIs412AndStarNeedsAPolicy() throws Exception {
        provisionCustomer("cust_star");
        mvc.perform(put("/api/v1/policies/cust_star").header("X-API-Key", "test-key")
                        .header("If-Match", "*")
                        .contentType("application/yaml").content(yaml("cust_star")))
                .andExpect(status().isPreconditionFailed());
        putYaml("cust_star", yaml("cust_star"));
        mvc.perform(put("/api/v1/policies/cust_star").header("X-API-Key", "test-key")
                        .header("If-Match", "*")
                        .contentType("application/yaml").content(yaml("cust_star") + "\n# v2"))
                .andExpect(status().isOk());
    }

    @Test
    void weakIfMatchNeverMatches() throws Exception {
        provisionCustomer("cust_weak");
        String etag = putYaml("cust_weak", yaml("cust_weak"));
        mvc.perform(put("/api/v1/policies/cust_weak").header("X-API-Key", "test-key")
                        .header("If-Match", "W/" + etag)
                        .contentType("application/yaml").content(yaml("cust_weak") + "\n# v2"))
                .andExpect(status().isPreconditionFailed());
    }

    @Test
    void restoreAndDeleteHonorIfMatch() throws Exception {
        provisionCustomer("cust_imr");
        String v1 = putYaml("cust_imr", yaml("cust_imr"));
        String v2 = putYaml("cust_imr", yaml("cust_imr") + "\n# v2");

        mvc.perform(post("/api/v1/policies/cust_imr/versions/1/restore").header("X-API-Key", "test-key")
                        .header("If-Match", v1))
                .andExpect(status().isPreconditionFailed());
        String v3 = mvc.perform(post("/api/v1/policies/cust_imr/versions/1/restore")
                        .header("X-API-Key", "test-key").header("If-Match", v2))
                .andExpect(status().isOk())
                .andReturn().getResponse().getHeader("ETag");

        mvc.perform(delete("/api/v1/policies/cust_imr").header("X-API-Key", "test-key").header("If-Match", v2))
                .andExpect(status().isPreconditionFailed());
        mvc.perform(delete("/api/v1/policies/cust_imr").header("X-API-Key", "test-key").header("If-Match", v3))
                .andExpect(status().isNoContent());
    }

    @Test
    void concurrentWritesWithTheSameIfMatchHaveExactlyOneWinner() throws Exception {
        provisionCustomer("cust_race");
        String etag = putYaml("cust_race", yaml("cust_race"));
        int writers = 8;
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Integer>> results = new ArrayList<>();
        try (ExecutorService pool = Executors.newFixedThreadPool(writers)) {
            for (int i = 0; i < writers; i++) {
                String body = yaml("cust_race") + "\n# writer " + i;
                results.add(pool.submit(() -> {
                    start.await();
                    MvcResult r = mvc.perform(put("/api/v1/policies/cust_race")
                                    .header("X-API-Key", "test-key").header("If-Match", etag)
                                    .contentType("application/yaml").content(body))
                            .andReturn();
                    return r.getResponse().getStatus();
                }));
            }
            start.countDown();
            List<Integer> statuses = new ArrayList<>();
            for (Future<Integer> f : results) statuses.add(f.get());
            assertThat(statuses).filteredOn(s -> s == 200).hasSize(1);
            assertThat(statuses).filteredOn(s -> s == 412).hasSize(writers - 1);
        }
        mvc.perform(get("/api/v1/policies/cust_race/versions").header("X-API-Key", "test-key"))
                .andExpect(jsonPath("$.content", hasSize(2)));
    }

    @Test
    void historyRecordsTheActor() throws Exception {
        provisionCustomer("cust_audit");
        putYaml("cust_audit", yaml("cust_audit"));
        mvc.perform(put("/api/v1/policies/cust_audit").header("X-API-Key", "test-key")
                        .header("X-Actor", "alice@example.com")
                        .contentType("application/yaml").content(yaml("cust_audit") + "\n# v2"))
                .andExpect(status().isOk());
        mvc.perform(put("/api/v1/policies/cust_audit").header("X-API-Key", "test-key")
                        .header("X-Actor", "not a label!")
                        .contentType("application/yaml").content(yaml("cust_audit") + "\n# v3"))
                .andExpect(status().isOk());
        mvc.perform(post("/api/v1/policies/cust_audit/versions/1/restore").header("X-API-Key", "test-key")
                        .header("X-Actor", "bob"))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/policies/cust_audit/versions").header("X-API-Key", "test-key"))
                .andExpect(jsonPath("$.content[0].actor").value("operator:bob"))
                .andExpect(jsonPath("$.content[1].actor").value("operator"))
                .andExpect(jsonPath("$.content[2].actor").value("operator:alice@example.com"))
                .andExpect(jsonPath("$.content[3].actor").value("operator"));
    }

    @Test
    void tenantKeyCannotUseHistoryRestoreOrValidate() throws Exception {
        provisionCustomer("cust_tk");
        putYaml("cust_tk", yaml("cust_tk"));
        String key = tenantKeys.issue("cust_tk", "test").plaintextKey();

        mvc.perform(get("/api/v1/policies/cust_tk").header("X-API-Key", key))
                .andExpect(status().isOk());
        mvc.perform(get("/api/v1/policies/cust_tk/versions/1").header("X-API-Key", key))
                .andExpect(status().isForbidden());
        mvc.perform(post("/api/v1/policies/cust_tk/versions/1/restore").header("X-API-Key", key))
                .andExpect(status().isForbidden());
        mvc.perform(post("/api/v1/policies/cust_tk/validate").header("X-API-Key", key)
                        .contentType("application/yaml").content(yaml("cust_tk")))
                .andExpect(status().isForbidden());
    }
}
