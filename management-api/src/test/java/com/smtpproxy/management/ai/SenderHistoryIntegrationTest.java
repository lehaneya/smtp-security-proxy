package com.smtpproxy.management.ai;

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
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.ResultMatcher;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Sender-relationship history for the BEC checks (#96). Warm-up is 0 days here, so one record ends it. */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class SenderHistoryIntegrationTest {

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
        registry.add("management.sender-history.warmup-days", () -> "0");
        registry.add("management.sender-history.purge-interval-hours", () -> "0");
    }

    @Autowired MockMvc mvc;
    @Autowired CustomerRepository customerRepo;
    @Autowired TenantApiKeyRepository keyRepo;
    @Autowired TenantSchemaService tenantSchemaService;
    @Autowired SenderHistoryService service;
    @Autowired org.springframework.jdbc.core.JdbcTemplate jdbc;
    private final ObjectMapper json = new ObjectMapper();

    private static final String LOOKUP = """
            {"sender":"Billing@Acme-Supplies.test","recipients":["ap@example.com"],
             "senderDomain":"acme-supplies.test","replyToDomain":"elsewhere.test",
             "vendor":"acme-supplies.test","payment":["%s"]}""";

    @BeforeEach
    void setUp() {
        for (String schema : tenantSchemaService.listExistingTenantSchemas()) {
            tenantSchemaService.dropSchema(schema.substring("tenant_".length()));
        }
        customerRepo.deleteAll();
        keyRepo.deleteAll();
    }

    @Test
    void anEmptyHistoryIsLearningAndKnowsNobody() throws Exception {
        String key = tenant("acme");
        lookup(key, "acme", LOOKUP.formatted("IBAN:GB:1234"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.learning").value(true))
                .andExpect(jsonPath("$.contactKnown").value(false))
                .andExpect(jsonPath("$.senderDomainKnown").value(false))
                .andExpect(jsonPath("$.replyToDomainKnown").value(false))
                .andExpect(jsonPath("$.vendorPayment").doesNotExist());
    }

    @Test
    void aDeliveredMessageMakesTheSenderKnownAndVendorPaymentChangesShow() throws Exception {
        String key = tenant("acme");
        observe(key, """
                {"external":["billing@acme-supplies.test"],"internal":["ap@example.com"],
                 "domains":["acme-supplies.test"],"vendor":"acme-supplies.test","payment":["IBAN:GB:1234"]}""")
                .andExpect(status().isNoContent());

        lookup(key, "acme", LOOKUP.formatted("IBAN:GB:1234"))
                .andExpect(jsonPath("$.learning").value(false))
                .andExpect(jsonPath("$.contactKnown").value(true))
                .andExpect(jsonPath("$.senderDomainKnown").value(true))
                .andExpect(jsonPath("$.replyToDomainKnown").value(false))
                .andExpect(jsonPath("$.vendorPayment").value("KNOWN"));
        lookup(key, "acme", LOOKUP.formatted("IBAN:DE:9999"))
                .andExpect(jsonPath("$.vendorPayment").value("CHANGED"));
        // Another recipient at the tenant: not a contact yet.
        lookup(key, "acme", LOOKUP.formatted("IBAN:GB:1234").replace("ap@example.com", "ceo@example.com"))
                .andExpect(jsonPath("$.contactKnown").value(false));

        // Recording again counts, rather than duplicating.
        observe(key, """
                {"external":["billing@acme-supplies.test"],"internal":["ap@example.com"],"domains":[]}""")
                .andExpect(status().isNoContent());
        Long messages = jdbc.queryForObject("SELECT messages FROM \"tenant_acme\".sender_contacts", Long.class);
        assertThat(messages).isEqualTo(2);
    }

    @Test
    void summaryAndEraseForPeopleAuditedAndOnlyTheProxyKeyAsksOrReports() throws Exception {
        String acme = tenant("acme");
        String globex = tenant("globex");
        observe(acme, """
                {"external":["x@partner.test"],"internal":["ap@example.com"],"domains":["partner.test"]}""");

        mvc.perform(get("/api/v1/customers/acme/sender-history").header("X-API-Key", ADMIN))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.contacts").value(1))
                .andExpect(jsonPath("$.domains").value(1))
                .andExpect(jsonPath("$.learning").value(false));
        // The proxy's key may not read or erase it; another tenant's key may not ask.
        mvc.perform(get("/api/v1/customers/acme/sender-history").header("X-API-Key", acme)).andExpect(denied());
        mvc.perform(delete("/api/v1/customers/acme/sender-history").header("X-API-Key", acme)).andExpect(denied());
        lookup(globex, "acme", LOOKUP.formatted("ACCT:1234")).andExpect(denied());
        // The operator key isn't the proxy: it can't write history.
        mvc.perform(post("/api/v1/customers/acme/sender-history/observations").header("X-API-Key", ADMIN)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"external\":[\"a@b.test\"],\"internal\":[\"c@example.com\"]}")).andExpect(denied());

        mvc.perform(delete("/api/v1/customers/acme/sender-history").header("X-API-Key", ADMIN))
                .andExpect(status().isNoContent());
        mvc.perform(get("/api/v1/customers/acme/sender-history").header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.contacts").value(0))
                .andExpect(jsonPath("$.learning").value(true));
        mvc.perform(get("/api/v1/customers/acme/audit").header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.content[0].action").value("SENDER_HISTORY_CLEAR"));
    }

    @Test
    void fullNumbersAndMalformedAddressesAreRefused() throws Exception {
        String key = tenant("acme");
        lookup(key, "acme", LOOKUP.formatted("GB82WEST12345698765432")).andExpect(status().isBadRequest());
        observe(key, "{\"external\":[\"not an address\"],\"internal\":[\"ap@example.com\"]}")
                .andExpect(status().isBadRequest());
        observe(key, "{\"external\":[],\"internal\":[\"ap@example.com\"]}").andExpect(status().isBadRequest());
        observe(key, "{\"external\":[\"a@b.test\"],\"internal\":[\"ap@example.com\"],\"domains\":[\"bad domain\"]}")
                .andExpect(status().isBadRequest());
    }

    @Test
    void purgeDropsRowsNotSeenWithinRetention() throws Exception {
        String key = tenant("acme");
        observe(key, """
                {"external":["old@partner.test"],"internal":["ap@example.com"],"domains":["partner.test"]}""");
        jdbc.update("UPDATE \"tenant_acme\".sender_contacts SET last_seen = now() - interval '500 days'");

        assertThat(service.purge("acme")).isEqualTo(1);
        mvc.perform(get("/api/v1/customers/acme/sender-history").header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.contacts").value(0))
                .andExpect(jsonPath("$.domains").value(1));
    }

    private ResultActions lookup(String key, String id, String body) throws Exception {
        return mvc.perform(post("/api/v1/customers/{id}/sender-history/lookup", id).header("X-API-Key", key)
                .contentType(MediaType.APPLICATION_JSON).content(body));
    }

    private ResultActions observe(String key, String body) throws Exception {
        return mvc.perform(post("/api/v1/customers/acme/sender-history/observations").header("X-API-Key", key)
                .contentType(MediaType.APPLICATION_JSON).content(body));
    }

    private static ResultMatcher denied() {
        return result -> assertThat(result.getResponse().getStatus()).isIn(401, 403);
    }

    private String tenant(String id) throws Exception {
        mvc.perform(put("/api/v1/customers/{id}", id).header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"displayName\":\"T\",\"contactEmail\":\"ops@example.com\"}"))
                .andExpect(status().isCreated());
        String body = mvc.perform(post("/admin/v1/tenants/{id}/api-keys", id).header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"description\":\"proxy\"}"))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString();
        return json.readTree(body).get("key").asText();
    }
}
