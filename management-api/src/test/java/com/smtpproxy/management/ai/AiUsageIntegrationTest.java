package com.smtpproxy.management.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.smtpproxy.management.apikey.TenantApiKeyRepository;
import com.smtpproxy.management.customer.CustomerRepository;
import com.smtpproxy.management.multitenancy.TenantSchemaService;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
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

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** The AI add-on meter (10e): operator plan, gateway reports, budget webhooks. */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class AiUsageIntegrationTest {

    private static final String ADMIN = "admin-key";

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("smtp_proxy").withUsername("smtp_proxy").withPassword("smtp_proxy");

    @DynamicPropertySource
    static void datasource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("management.api.key", () -> ADMIN);
        registry.add("management.webhook-test.allow-private-addresses", () -> "true");
    }

    @Autowired MockMvc mvc;
    @Autowired CustomerRepository customerRepo;
    @Autowired TenantApiKeyRepository keyRepo;
    @Autowired TenantSchemaService tenantSchemaService;
    private final ObjectMapper json = new ObjectMapper();

    private HttpServer receiver;
    private final List<JsonNode> hooks = new CopyOnWriteArrayList<>();

    @BeforeEach
    void setUp() throws Exception {
        for (String schema : tenantSchemaService.listExistingTenantSchemas()) {
            tenantSchemaService.dropSchema(schema.substring("tenant_".length()));
        }
        customerRepo.deleteAll();
        keyRepo.deleteAll();
        receiver = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        receiver.createContext("/hook", ex -> {
            hooks.add(json.readTree(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
            ex.sendResponseHeaders(204, -1);
            ex.close();
        });
        receiver.start();
    }

    @AfterEach
    void tearDown() {
        receiver.stop(0);
    }

    @Test
    void withoutAPlanTheTenantHasNoAddOn() throws Exception {
        String key = tenant("acme");
        mvc.perform(get("/api/v1/customers/acme/ai-usage").header("X-API-Key", key))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.monthlyTokens").doesNotExist())
                .andExpect(jsonPath("$.exhausted").value(true));
    }

    @Test
    void reportsAddUpAndCrossingsAlertOnceEach() throws Exception {
        String key = tenant("acme");
        plan("acme", "{\"tier\":\"standard\",\"monthlyTokens\":1000}").andExpect(status().isOk());

        report(key, 700, 100).andExpect(jsonPath("$.usedTokens").value(800))
                .andExpect(jsonPath("$.percentUsed").value(80))
                .andExpect(jsonPath("$.exhausted").value(false));
        awaitHooks(1);
        report(key, 10, 0).andExpect(status().isOk());
        report(key, 150, 50).andExpect(jsonPath("$.exhausted").value(true))
                .andExpect(jsonPath("$.requests").value(3));
        awaitHooks(2);
        TimeUnit.MILLISECONDS.sleep(300);   // nothing more arrives

        assertThat(hooks).extracting(h -> h.get("percent").asInt()).containsExactly(80, 100);
        assertThat(hooks.getFirst().get("event").asText()).isEqualTo("ai_budget");
        assertThat(hooks.get(1).get("exhausted").asBoolean()).isTrue();

        // Raising the budget re-arms the alerts above the new level.
        plan("acme", "{\"tier\":\"plus\",\"monthlyTokens\":2000}")
                .andExpect(jsonPath("$.percentUsed").value(50)).andExpect(jsonPath("$.tier").value("plus"));
        report(key, 800, 0);
        awaitHooks(3);
        assertThat(hooks.get(2).get("percent").asInt()).isEqualTo(80);
    }

    @Test
    void onlyTheTenantsOwnKeyReportsAndOnlyTheOperatorSetsThePlan() throws Exception {
        String acme = tenant("acme");
        String globex = tenant("globex");
        report(globex, "acme", 1, 1).andExpect(denied());
        mvc.perform(put("/admin/v1/tenants/acme/ai-plan").header("X-API-Key", acme)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"monthlyTokens\":999999999}"))
                .andExpect(denied());
        report(acme, -1, 0).andExpect(status().isBadRequest());
        report(acme, 0, 3_000_000).andExpect(status().isBadRequest());
        plan("acme", "{\"tier\":\"bad\\ntier\",\"monthlyTokens\":1}").andExpect(status().isBadRequest());
        plan("ghost", "{\"monthlyTokens\":1}").andExpect(status().isNotFound());
    }

    private org.springframework.test.web.servlet.ResultActions plan(String id, String body) throws Exception {
        return mvc.perform(put("/admin/v1/tenants/{id}/ai-plan", id).header("X-API-Key", ADMIN)
                .contentType(MediaType.APPLICATION_JSON).content(body));
    }

    private org.springframework.test.web.servlet.ResultActions report(String key, long in, long out) throws Exception {
        return report(key, "acme", in, out);
    }

    private org.springframework.test.web.servlet.ResultActions report(String key, String id, long in, long out)
            throws Exception {
        return mvc.perform(post("/api/v1/customers/{id}/ai-usage", id).header("X-API-Key", key)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"inputTokens\":" + in + ",\"outputTokens\":" + out + "}"));
    }

    private void awaitHooks(int n) throws InterruptedException {
        for (int i = 0; i < 100 && hooks.size() < n; i++) TimeUnit.MILLISECONDS.sleep(50);
        assertThat(hooks).hasSize(n);
    }

    private static ResultMatcher denied() {
        return result -> assertThat(result.getResponse().getStatus()).isIn(401, 403);
    }

    /** Creates the tenant with a policy whose webhook is the local receiver; returns its key. */
    private String tenant(String id) throws Exception {
        mvc.perform(put("/api/v1/customers/{id}", id).header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"displayName\":\"T\",\"contactEmail\":\"ops@example.com\"}"))
                .andExpect(status().isCreated());
        mvc.perform(put("/api/v1/policies/{id}", id).header("X-API-Key", ADMIN)
                        .contentType("application/yaml")
                        .content("customerId: " + id + "\nversion: 1\nwebhook:\n  url: http://127.0.0.1:"
                                + receiver.getAddress().getPort() + "/hook\n  secret: s3cret-value-123\n"))
                .andExpect(status().isOk());
        String body = mvc.perform(post("/admin/v1/tenants/{id}/api-keys", id).header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"description\":\"proxy\"}"))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString();
        return json.readTree(body).get("key").asText();
    }
}
