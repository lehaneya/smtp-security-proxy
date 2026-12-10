package com.smtpproxy.management.audit;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.smtpproxy.management.apikey.TenantApiKeyRepository;
import com.smtpproxy.management.apikey.TenantApiKeyService;
import com.smtpproxy.management.customer.CustomerRepository;
import com.smtpproxy.management.deployment.DeploymentService;
import com.smtpproxy.management.deployment.ProvisioningJobs;
import com.smtpproxy.management.deployment.ProvisioningJobs.JobState;
import com.smtpproxy.management.deployment.ProvisioningJobs.Phase;
import com.smtpproxy.management.deployment.TenantDeploymentRepository;
import com.smtpproxy.management.multitenancy.TenantSchemaService;
import com.smtpproxy.management.security.PortalJwtConfig;
import com.smtpproxy.management.security.PortalJwtConfig.PortalJwtDecoderHolder;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Phase 9e: audit log, applied policy version, and the operator's tenant list. */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class PortalVisibilityIntegrationTest {

    private static final String ADMIN = "admin-key";
    private static final String ISSUER = "https://idp.test/pool";
    private static final String CLIENT = "portal-client";
    private static final RSAKey SIGNING = rsa();

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("smtp_proxy").withUsername("smtp_proxy").withPassword("smtp_proxy");

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("spring.datasource.url", postgres::getJdbcUrl);
        r.add("spring.datasource.username", postgres::getUsername);
        r.add("spring.datasource.password", postgres::getPassword);
        r.add("management.api.key", () -> ADMIN);
        r.add("management.provisioning.enabled", () -> "true");
        r.add("management.provisioning.target", () -> "LEAN");
        r.add("management.provisioning.namespace", () -> "smtp-test");
        r.add("management.provisioning.poll-interval-ms", () -> "3600000");
        // Every poll is written, so each step below is visible at once (throttling: ProxyPolicySyncTest).
        r.add("management.policy-sync.touch-interval", () -> "PT0S");
    }

    static class FakeJobs implements ProvisioningJobs {
        final List<JobRequest> started = new CopyOnWriteArrayList<>();
        final Map<String, JobState> states = new ConcurrentHashMap<>();

        @Override public void start(JobRequest r) {
            started.add(r);
            states.put(r.jobName(), new JobState(Phase.RUNNING, null));
        }
        @Override public JobState state(String jobName) {
            return states.getOrDefault(jobName, new JobState(Phase.NOT_FOUND, null));
        }
        void finish(Phase phase, String message) {
            states.put(started.get(started.size() - 1).jobName(), new JobState(phase, message));
        }
    }

    @TestConfiguration
    static class Fakes {
        @Bean @Primary FakeJobs fakeJobs() { return new FakeJobs(); }

        @Bean @Primary
        PortalJwtDecoderHolder testDecoder() throws Exception {
            NimbusJwtDecoder d = NimbusJwtDecoder.withPublicKey(SIGNING.toRSAPublicKey()).build();
            d.setJwtValidator(PortalJwtConfig.validator(ISSUER, List.of(CLIENT)));
            return new PortalJwtDecoderHolder(d);
        }
    }

    @Autowired MockMvc mvc;
    @Autowired FakeJobs jobs;
    @Autowired DeploymentService deploymentService;
    @Autowired TenantDeploymentRepository deployments;
    @Autowired CustomerRepository customers;
    @Autowired TenantSchemaService schemas;
    @Autowired TenantApiKeyService tenantKeys;
    @Autowired TenantApiKeyRepository keyRepo;
    @Autowired AuditEventRepository auditRepo;
    @Autowired JdbcTemplate jdbc;
    private final ObjectMapper json = new ObjectMapper();

    private String bob;

    @BeforeEach
    void clean() throws Exception {
        deployments.deleteAll();
        for (String schema : schemas.listExistingTenantSchemas()) {
            schemas.dropSchema(schema.substring("tenant_".length()));
        }
        customers.deleteAll();
        keyRepo.deleteAll();
        jdbc.update("DELETE FROM public.proxy_policy_sync");
        auditRepo.deleteAll();
        jobs.started.clear();
        jobs.states.clear();
        createCustomer("acme");
        createCustomer("globex");
        bob = customerUser("acme", "bob@acme.test");
    }

    // ---- audit log ----

    @Test
    void policyAndSmtpUserChangesAreAuditedWithTheActor() throws Exception {
        String v1 = mvc.perform(put("/api/v1/policies/acme").header("X-API-Key", ADMIN).header("X-Actor", "alice-ops")
                        .contentType("application/yaml").content(policy("acme", "first")))
                .andExpect(status().isOk()).andReturn().getResponse().getHeader("ETag");
        mvc.perform(put("/api/v1/policies/acme").with(bearer(bob)).header("If-Match", v1)
                        .contentType("application/yaml").content(policy("acme", "second")))
                .andExpect(status().isOk());
        int before = (int) auditRepo.count();
        // A refused write records nothing: the entry commits with the change or not at all.
        mvc.perform(put("/api/v1/policies/acme").with(bearer(bob)).header("If-Match", v1)
                        .contentType("application/yaml").content(policy("acme", "stale")))
                .andExpect(status().isPreconditionFailed());
        assertThat(auditRepo.count()).isEqualTo(before);
        mvc.perform(post("/api/v1/policies/acme/versions/1/restore").header("X-API-Key", ADMIN))
                .andExpect(status().isOk());
        mvc.perform(delete("/api/v1/policies/acme").header("X-API-Key", ADMIN))
                .andExpect(status().isNoContent());

        String generated = json.readTree(mvc.perform(post("/api/v1/customers/acme/smtp-users").with(bearer(bob))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"username\":\"scanner\"}"))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString()).get("password").asText();
        mvc.perform(put("/api/v1/customers/acme/smtp-users/scanner/password").with(bearer(bob))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"password\":\"supplied-password-1\"}"))
                .andExpect(status().isOk());
        mvc.perform(delete("/api/v1/customers/acme/smtp-users/scanner").header("X-API-Key", ADMIN))
                .andExpect(status().isNoContent());
        mvc.perform(put("/api/v1/customers/acme").header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"displayName\":\"Acme Inc\",\"contactEmail\":\"ops@example.com\"}"))
                .andExpect(status().isOk());
        // An identical PUT changes nothing and records nothing.
        mvc.perform(put("/api/v1/customers/acme").header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"displayName\":\"Acme Inc\",\"contactEmail\":\"ops@example.com\"}"))
                .andExpect(status().isOk());

        String body = mvc.perform(get("/api/v1/customers/acme/audit").with(bearer(bob)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.page.totalElements").value(9))
                .andReturn().getResponse().getContentAsString();
        assertThat(body).doesNotContain(generated).doesNotContain("supplied-password-1").doesNotContain("$2a$");
        JsonNode events = json.readTree(body).get("content");
        assertThat(actions(events)).containsExactly(
                "CUSTOMER_UPDATE", "SMTP_USER_DELETE", "SMTP_USER_PASSWORD_RESET", "SMTP_USER_CREATE",
                "POLICY_DELETE", "POLICY_RESTORE", "POLICY_UPDATE", "POLICY_UPDATE", "CUSTOMER_CREATE");
        assertThat(events.get(0).get("details").get("changed").get(0).asText()).isEqualTo("displayName");
        assertThat(events.get(1).get("actor").asText()).isEqualTo("operator");
        assertThat(events.get(1).get("target").asText()).isEqualTo("scanner");
        assertThat(events.get(2).get("details").get("passwordGenerated").asBoolean()).isFalse();
        assertThat(events.get(3).get("details").get("passwordGenerated").asBoolean()).isTrue();
        assertThat(events.get(3).get("actor").asText()).isEqualTo("user:bob@acme.test");
        assertThat(events.get(4).get("target").asText()).isEqualTo("v3");
        assertThat(events.get(5).get("target").asText()).isEqualTo("v3");
        assertThat(events.get(5).get("details").get("restoredFrom").asLong()).isEqualTo(1);
        assertThat(events.get(5).get("details").get("previousVersion").asLong()).isEqualTo(2);
        assertThat(events.get(6).get("actor").asText()).isEqualTo("user:bob@acme.test");
        assertThat(events.get(6).get("details").get("version").asLong()).isEqualTo(2);
        assertThat(events.get(7).get("actor").asText()).isEqualTo("operator:alice-ops");
        assertThat(events.get(7).get("customerId").asText()).isEqualTo("acme");
        assertThat(events.get(7).get("details").get("contentType").asText()).startsWith("application/yaml");
        // Customers aren't told who asked through the operator key unless X-Actor says so.
        assertThat(events.get(8).get("actor").asText()).isEqualTo("operator");
    }

    @Test
    void auditLogAccessFiltersAndPaging() throws Exception {
        mvc.perform(put("/api/v1/policies/globex").header("X-API-Key", ADMIN).header("X-Actor", "Alice.Ops")
                        .contentType("application/yaml").content(policy("globex", "g")))
                .andExpect(status().isOk());
        String key = json.readTree(mvc.perform(post("/admin/v1/tenants/acme/api-keys").header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"description\":\"proxy\"}"))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString()).get("key").asText();

        mvc.perform(get("/api/v1/customers/globex/audit").with(bearer(bob))).andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/customers/acme/audit").header("X-API-Key", key)).andExpect(status().isForbidden());
        mvc.perform(get("/admin/v1/audit").with(bearer(bob))).andExpect(status().isForbidden());
        mvc.perform(get("/admin/v1/audit")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/customers/{id}/audit", "Bad..Id").header("X-API-Key", ADMIN))
                .andExpect(status().isBadRequest());

        // acme: CUSTOMER_CREATE, API_KEY_ISSUE; globex: CUSTOMER_CREATE, POLICY_UPDATE
        mvc.perform(get("/admin/v1/audit").header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.page.totalElements").value(4))
                .andExpect(jsonPath("$.content[0].action").value("API_KEY_ISSUE"))
                .andExpect(jsonPath("$.content[0].target").value(org.hamcrest.Matchers.startsWith("smpk_")));
        mvc.perform(get("/admin/v1/audit").param("customerId", "globex").header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.page.totalElements").value(2));
        mvc.perform(get("/admin/v1/audit").param("action", "POLICY_UPDATE").param("action", "API_KEY_ISSUE")
                        .header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.page.totalElements").value(2));
        mvc.perform(get("/admin/v1/audit").param("actor", "alice.OPS").header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.page.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].actor").value("operator:Alice.Ops"));
        mvc.perform(get("/admin/v1/audit").param("actor", "_").header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.page.totalElements").value(0));
        mvc.perform(get("/api/v1/customers/acme/audit").param("action", "CUSTOMER_CREATE").with(bearer(bob)))
                .andExpect(jsonPath("$.page.totalElements").value(1));
        Instant now = Instant.now();
        mvc.perform(get("/admin/v1/audit").param("from", now.minusSeconds(60).toString())
                        .param("to", now.plusSeconds(60).toString()).header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.page.totalElements").value(4));
        mvc.perform(get("/admin/v1/audit").param("to", now.minusSeconds(60).toString()).header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.page.totalElements").value(0));
        mvc.perform(get("/admin/v1/audit").param("size", "3").param("page", "1").param("sort", "action,asc")
                        .header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.content.length()").value(1))
                .andExpect(jsonPath("$.content[0].action").value("POLICY_UPDATE"))
                .andExpect(jsonPath("$.page.totalPages").value(2));

        for (var bad : List.of(
                get("/admin/v1/audit").param("action", "BOGUS"),
                get("/admin/v1/audit").param("sort", "details"),
                get("/admin/v1/audit").param("from", "yesterday"),
                get("/admin/v1/audit").param("from", now.toString()).param("to", now.toString()))) {
            mvc.perform(bad.header("X-API-Key", ADMIN)).andExpect(status().isBadRequest());
        }
    }

    @Test
    void auditEntriesOutliveTheCustomer() throws Exception {
        mvc.perform(delete("/api/v1/customers/globex").header("X-API-Key", ADMIN)).andExpect(status().isNoContent());
        mvc.perform(get("/api/v1/customers/globex/audit").header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.content[0].action").value("CUSTOMER_DELETE"))
                .andExpect(jsonPath("$.content[1].action").value("CUSTOMER_CREATE"));
    }

    @Test
    void deploymentLifecycleIsAuditedWithOperatorAndSystemActors() throws Exception {
        apply("acme", "{\"hostname\":\"mail.acme.test\",\"relayHost\":\"mx.acme.test\"}");
        jobs.finish(Phase.FAILED, "helm: timed out\n" + "x".repeat(2000));
        deploymentService.reconcile();
        apply("acme", "{\"hostname\":\"mail.acme.test\",\"relayHost\":\"mx.acme.test\"}");
        jobs.finish(Phase.SUCCEEDED, "ready");
        deploymentService.reconcile();
        mvc.perform(delete("/api/v1/customers/acme").header("X-API-Key", ADMIN).header("X-Actor", "sales-1"))
                .andExpect(status().isAccepted());
        jobs.finish(Phase.SUCCEEDED, "removed");
        deploymentService.reconcile();

        JsonNode events = json.readTree(mvc.perform(get("/admin/v1/audit").param("customerId", "acme")
                        .header("X-API-Key", ADMIN))
                .andReturn().getResponse().getContentAsString()).get("content");
        assertThat(actions(events)).containsExactly("CUSTOMER_DELETE", "DEPLOYMENT_REMOVED",
                "CUSTOMER_DELETE_REQUESTED", "DEPLOYMENT_READY", "DEPLOYMENT_APPLY", "DEPLOYMENT_FAILED",
                "DEPLOYMENT_APPLY", "CUSTOMER_CREATE");
        assertThat(events.get(0).get("actor").asText()).isEqualTo("system");
        assertThat(events.get(0).get("details").get("requestedBy").asText()).isEqualTo("operator:sales-1");
        assertThat(events.get(1).get("details").get("customerDeleted").asBoolean()).isTrue();
        assertThat(events.get(2).get("actor").asText()).isEqualTo("operator:sales-1");
        assertThat(events.get(3).get("actor").asText()).isEqualTo("system");
        assertThat(events.get(4).get("details").get("attempt").asInt()).isEqualTo(2);
        assertThat(events.get(4).get("details").get("smtpPort").asInt()).isEqualTo(25);
        assertThat(events.get(5).get("details").get("message").asText()).startsWith("helm: timed out").hasSizeLessThan(600);
        assertThat(events.get(6).get("target").asText()).isEqualTo("mail.acme.test");
    }

    // ---- applied policy version ----

    @Test
    void policyStatusFollowsTheProxysOwnPolls() throws Exception {
        String key = tenantKeys.issue("acme", "proxy").plaintextKey();
        policyState("NO_POLICY");

        String e1 = write(null, "one");
        policyState("NEVER_POLLED").andExpect(jsonPath("$.currentVersion").value(1));
        // Portal users and the policy reader read the policy too; only the proxy's key counts.
        mvc.perform(get("/api/v1/policies/acme").with(bearer(bob))).andExpect(status().isOk());
        policyState("NEVER_POLLED");

        poll(key, null, 200);   // fresh proxy: handed v1, nothing applied yet
        policyState("PENDING")
                .andExpect(jsonPath("$.deliveredVersion").value(1))
                .andExpect(jsonPath("$.appliedVersion").doesNotExist())
                .andExpect(jsonPath("$.lastPolledAt").exists());
        poll(key, e1, 304);     // loaded it
        policyState("UP_TO_DATE").andExpect(jsonPath("$.appliedVersion").value(1))
                .andExpect(jsonPath("$.appliedEtag").value(e1.replace("\"", "")));

        String e2 = write(e1, "two");
        policyState("PENDING").andExpect(jsonPath("$.currentVersion").value(2)).andExpect(jsonPath("$.appliedVersion").value(1));
        poll(key, e1, 200);
        policyState("PENDING").andExpect(jsonPath("$.appliedVersion").value(1)).andExpect(jsonPath("$.deliveredVersion").value(2));
        poll(key, e2, 304);
        policyState("UP_TO_DATE").andExpect(jsonPath("$.appliedVersion").value(2));

        // A restore of v1 is v3 with v1's body and ETag: the proxy still holding v2 is behind...
        mvc.perform(post("/api/v1/policies/acme/versions/1/restore").header("X-API-Key", ADMIN)).andExpect(status().isOk());
        poll(key, e2, 200);
        policyState("PENDING").andExpect(jsonPath("$.appliedVersion").value(2)).andExpect(jsonPath("$.deliveredVersion").value(3));
        // ...and holding that ETag again is v3, not v1.
        poll(key, e1, 304);
        policyState("UP_TO_DATE").andExpect(jsonPath("$.appliedVersion").value(3));

        jdbc.update("UPDATE public.proxy_policy_sync SET last_poll_at = now() - interval '1 hour'");
        policyState("OFFLINE").andExpect(jsonPath("$.appliedVersion").value(3));

        mvc.perform(get("/api/v1/policies/acme/status").header("X-API-Key", key)).andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/policies/globex/status").with(bearer(bob))).andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/policies/nobody/status").header("X-API-Key", ADMIN)).andExpect(status().isNotFound());

        mvc.perform(delete("/api/v1/customers/acme").header("X-API-Key", ADMIN)).andExpect(status().isNoContent());
        assertThat(jdbc.queryForObject("SELECT count(*) FROM public.proxy_policy_sync", Integer.class)).isZero();
    }

    // ---- operator tenant list ----

    @Test
    void operatorTenantListShowsProvisioningAndPolicyStatus() throws Exception {
        createCustomer("initech");
        apply("acme", "{\"hostname\":\"mail.acme.test\",\"relayHost\":\"mx.acme.test\"}");
        jobs.finish(Phase.SUCCEEDED, "ready");
        deploymentService.reconcile();
        apply("initech", "{\"hostname\":\"mail.initech.test\",\"relayHost\":\"mx.initech.test\","
                + "\"smtpPort\":2525,\"submissionPort\":2587}");
        jobs.finish(Phase.FAILED, "boom");
        deploymentService.reconcile();
        write(null, "one");
        String key = tenantKeys.issue("acme", "proxy").plaintextKey();
        String e = mvc.perform(get("/api/v1/policies/acme").header("X-API-Key", key))
                .andReturn().getResponse().getHeader("ETag");
        poll(key, e, 304);

        mvc.perform(get("/admin/v1/tenants").header("X-API-Key", ADMIN))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.page.totalElements").value(3))
                .andExpect(jsonPath("$.content[0].customerId").value("acme"))
                .andExpect(jsonPath("$.content[0].displayName").value("T"))
                .andExpect(jsonPath("$.content[0].deployment.status").value("READY"))
                .andExpect(jsonPath("$.content[0].deployment.hostname").value("mail.acme.test"))
                .andExpect(jsonPath("$.content[0].deployment.requestedBy").value("operator"))
                .andExpect(jsonPath("$.content[0].policy.state").value("UP_TO_DATE"))
                .andExpect(jsonPath("$.content[0].policy.currentVersion").value(1))
                .andExpect(jsonPath("$.content[0].policy.appliedVersion").value(1))
                .andExpect(jsonPath("$.content[1].customerId").value("globex"))
                .andExpect(jsonPath("$.content[1].deployment").doesNotExist())
                .andExpect(jsonPath("$.content[1].policy.state").value("NO_POLICY"))
                .andExpect(jsonPath("$.content[2].deployment.status").value("FAILED"))
                .andExpect(jsonPath("$.content[2].deployment.hasMessage").value(true))
                .andExpect(jsonPath("$.content[2].deployment.smtpPort").value(2525));

        mvc.perform(get("/admin/v1/tenants").param("deployment", "READY").header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.page.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].customerId").value("acme"));
        mvc.perform(get("/admin/v1/tenants").param("deployment", "none").header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.page.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].customerId").value("globex"));
        mvc.perform(get("/admin/v1/tenants").param("deployment", "FAILED,NONE").header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.page.totalElements").value(2));
        mvc.perform(get("/admin/v1/tenants").param("deployment", "FAILED").param("q", "INIT").header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.page.totalElements").value(1));
        mvc.perform(get("/admin/v1/tenants").param("size", "1").param("sort", "customerId,desc")
                        .header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.page.totalPages").value(3))
                .andExpect(jsonPath("$.content[0].customerId").value("initech"));

        mvc.perform(get("/admin/v1/tenants").param("deployment", "LIVE").header("X-API-Key", ADMIN))
                .andExpect(status().isBadRequest());
        mvc.perform(get("/admin/v1/tenants").param("sort", "contactEmail").header("X-API-Key", ADMIN))
                .andExpect(status().isBadRequest());
        mvc.perform(get("/admin/v1/tenants").with(bearer(bob))).andExpect(status().isForbidden());
        mvc.perform(get("/admin/v1/tenants").header("X-API-Key", key)).andExpect(status().isForbidden());
    }

    // ---- helpers ----

    private static List<String> actions(JsonNode events) {
        List<String> out = new ArrayList<>();
        events.forEach(e -> out.add(e.get("action").asText()));
        return out;
    }

    private String write(String ifMatch, String marker) throws Exception {
        MockHttpServletRequestBuilder b = put("/api/v1/policies/acme").header("X-API-Key", ADMIN)
                .contentType("application/yaml").content(policy("acme", marker));
        if (ifMatch != null) b.header("If-Match", ifMatch);
        return mvc.perform(b).andExpect(status().isOk()).andReturn().getResponse().getHeader("ETag");
    }

    private void poll(String key, String ifNoneMatch, int expected) throws Exception {
        MockHttpServletRequestBuilder b = get("/api/v1/policies/acme").header("X-API-Key", key);
        if (ifNoneMatch != null) b.header("If-None-Match", ifNoneMatch);
        mvc.perform(b).andExpect(status().is(expected));
    }

    private org.springframework.test.web.servlet.ResultActions policyState(String state) throws Exception {
        return mvc.perform(get("/api/v1/policies/acme/status").with(bearer(bob)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.state").value(state));
    }

    private void apply(String id, String body) throws Exception {
        mvc.perform(put("/admin/v1/tenants/{id}/deployment", id).header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isAccepted());
    }

    private void createCustomer(String id) throws Exception {
        mvc.perform(put("/api/v1/customers/{id}", id).header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"displayName\":\"T\",\"contactEmail\":\"ops@example.com\"}"))
                .andExpect(status().isCreated());
    }

    private static String policy(String customerId, String marker) {
        return """
                # %s
                customerId: %s
                upstreamHost: mx.example.test
                """.formatted(marker, customerId);
    }

    private static RequestPostProcessor bearer(String token) {
        return r -> { r.addHeader("Authorization", "Bearer " + token); return r; };
    }

    private static String customerUser(String customerId, String username) {
        Instant now = Instant.now();
        JwtClaimsSet claims = JwtClaimsSet.builder().issuer(ISSUER).audience(List.of(CLIENT))
                .subject("sub-" + username).issuedAt(now).expiresAt(now.plusSeconds(600))
                .claim("username", username).claim("customer_id", customerId).build();
        NimbusJwtEncoder enc = new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(SIGNING)));
        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256).keyId(SIGNING.getKeyID()).build();
        return enc.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
    }

    private static RSAKey rsa() {
        try {
            return new RSAKeyGenerator(2048).keyID("k").generate();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
