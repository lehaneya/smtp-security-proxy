package com.smtpproxy.management.deployment;

import com.smtpproxy.management.apikey.TenantApiKeyRepository;
import com.smtpproxy.management.apikey.TenantApiKeyService;
import com.smtpproxy.management.customer.CustomerRepository;
import com.smtpproxy.management.deployment.ProvisioningJobs.JobState;
import com.smtpproxy.management.deployment.ProvisioningJobs.Phase;
import com.smtpproxy.management.multitenancy.TenantSchemaService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.matchesPattern;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Phase 9b: deployments carried out by provisioner Jobs (a fake runner stands in for Kubernetes). */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class DeploymentIntegrationTest {

    private static final String ADMIN = "admin-key";
    private static final String PROVISIONER = "provisioner-key";

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("smtp_proxy").withUsername("smtp_proxy").withPassword("smtp_proxy");

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("spring.datasource.url", postgres::getJdbcUrl);
        r.add("spring.datasource.username", postgres::getUsername);
        r.add("spring.datasource.password", postgres::getPassword);
        r.add("management.api.key", () -> ADMIN);
        r.add("management.api.provisioner-key", () -> PROVISIONER);
        r.add("management.provisioning.enabled", () -> "true");
        r.add("management.provisioning.target", () -> "LEAN");
        r.add("management.provisioning.namespace", () -> "smtp-test");
        r.add("management.provisioning.reserved-ports", () -> "465");
        // The reconciler is driven by hand below.
        r.add("management.provisioning.poll-interval-ms", () -> "3600000");
    }

    /** Records started Jobs; each test sets their outcome. */
    static class FakeJobs implements ProvisioningJobs {
        final List<JobRequest> started = new CopyOnWriteArrayList<>();
        final Map<String, JobState> states = new ConcurrentHashMap<>();
        volatile RuntimeException failStart;

        @Override public void start(JobRequest r) {
            if (failStart != null) throw failStart;
            started.add(r);
            states.put(r.jobName(), new JobState(Phase.RUNNING, null));
        }
        @Override public JobState state(String jobName) {
            return states.getOrDefault(jobName, new JobState(Phase.NOT_FOUND, null));
        }
        JobRequest last() { return started.get(started.size() - 1); }
        void finish(Phase phase, String message) { states.put(last().jobName(), new JobState(phase, message)); }
    }

    @TestConfiguration
    static class Fake {
        @Bean @Primary FakeJobs fakeJobs() { return new FakeJobs(); }
    }

    @Autowired MockMvc mvc;
    @Autowired FakeJobs jobs;
    @Autowired DeploymentService service;
    @Autowired TenantDeploymentRepository deployments;
    @Autowired CustomerRepository customers;
    @Autowired TenantSchemaService schemas;
    @Autowired TenantApiKeyService tenantKeys;
    @Autowired TenantApiKeyRepository keyRepo;

    @BeforeEach
    void clean() throws Exception {
        deployments.deleteAll();
        for (String schema : schemas.listExistingTenantSchemas()) {
            schemas.dropSchema(schema.substring("tenant_".length()));
        }
        customers.deleteAll();
        keyRepo.deleteAll();
        jobs.started.clear();
        jobs.states.clear();
        jobs.failStart = null;
        createCustomer("acme_corp");
        createCustomer("globex");
    }

    @Test
    void provisionRunsAJobAndBecomesReady() throws Exception {
        apply("acme_corp", "{\"hostname\":\"Mail.Acme.test\",\"relayHost\":\"mx.acme.test\"}")
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.status").value("PENDING"))
                .andExpect(jsonPath("$.hostname").value("mail.acme.test"))
                .andExpect(jsonPath("$.relayPort").value(25))
                .andExpect(jsonPath("$.smtpPort").value(25))
                .andExpect(jsonPath("$.submissionPort").value(587))
                .andExpect(jsonPath("$.attempt").value(1))
                .andExpect(jsonPath("$.requestedBy").value("operator"))
                .andExpect(jsonPath("$.jobName", matchesPattern("tp-acme-corp-[0-9a-f]{6}-up-1")));

        var job = jobs.last();
        assertThat(job.action()).isEqualTo(ProvisioningJobs.Action.UP);
        assertThat(job.env()).containsEntry("CUSTOMER_ID", "acme_corp")
                .containsEntry("CUSTOMER_SLUG", "acme-corp")
                .containsEntry("MAIL_HOSTNAME", "mail.acme.test")
                .containsEntry("RELAY_HOST", "mx.acme.test")
                .containsEntry("SMTP_PORT", "25")
                .containsEntry("SUBMISSION_PORT", "587")
                .containsEntry("PROVISIONING_TARGET", "lean");

        // still running
        service.reconcile();
        assertStatus("acme_corp", "PENDING");
        // a second request while the Job runs is refused, and so is deleting the customer
        apply("acme_corp", "{\"hostname\":\"mail.acme.test\",\"relayHost\":\"mx.acme.test\"}")
                .andExpect(status().isConflict());
        mvc.perform(delete("/api/v1/customers/acme_corp").header("X-API-Key", ADMIN))
                .andExpect(status().isConflict());

        jobs.finish(Phase.SUCCEEDED, "smtp-proxy-acme-corp ready on :25/:587");
        service.reconcile();
        mvc.perform(get("/admin/v1/tenants/acme_corp/deployment").header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.status").value("READY"))
                .andExpect(jsonPath("$.message").value("smtp-proxy-acme-corp ready on :25/:587"));
        mvc.perform(get("/admin/v1/deployments").header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].customerId").value("acme_corp"));
    }

    @Test
    void failedJobIsRetriedByRepeatingThePut() throws Exception {
        apply("acme_corp", "{\"hostname\":\"mail.acme.test\",\"relayHost\":\"10.0.0.5\",\"relayPort\":2525}")
                .andExpect(status().isAccepted());
        jobs.finish(Phase.FAILED, "helm: timed out waiting for the condition");
        service.reconcile();
        mvc.perform(get("/admin/v1/tenants/acme_corp/deployment").header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.status").value("FAILED"))
                .andExpect(jsonPath("$.message").value("helm: timed out waiting for the condition"));

        // Retry keeps the settings and ports, with a new attempt and Job.
        apply("acme_corp", "{\"hostname\":\"mail.acme.test\",\"relayHost\":\"10.0.0.5\",\"relayPort\":2525}")
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.attempt").value(2))
                .andExpect(jsonPath("$.message").doesNotExist())
                .andExpect(jsonPath("$.jobName", matchesPattern(".*-up-2")));
        assertThat(jobs.started).hasSize(2);

        // A Job that disappears (deleted by hand, TTL) is a failure too.
        jobs.states.clear();
        service.reconcile();
        assertStatus("acme_corp", "FAILED");
    }

    @Test
    void portsAreUniqueAcrossTenantsAndReservedPortsAreRefused() throws Exception {
        apply("acme_corp", "{\"hostname\":\"mail.acme.test\",\"relayHost\":\"mx.acme.test\"}")
                .andExpect(status().isAccepted());
        // lean default 25/587 is taken by acme_corp
        apply("globex", "{\"hostname\":\"mail.globex.test\",\"relayHost\":\"mx.globex.test\"}")
                .andExpect(status().isConflict());
        apply("globex", "{\"hostname\":\"mail.globex.test\",\"relayHost\":\"mx.globex.test\","
                + "\"smtpPort\":465,\"submissionPort\":2587}")
                .andExpect(status().isConflict());
        apply("globex", "{\"hostname\":\"mail.globex.test\",\"relayHost\":\"mx.globex.test\","
                + "\"smtpPort\":2525,\"submissionPort\":2587}")
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.smtpPort").value(2525));
        assertThat(jobs.started).hasSize(2);
    }

    @Test
    void invalidRequestsAreRefusedWithoutStartingAJob() throws Exception {
        for (String body : List.of(
                "{\"hostname\":\"not a host\",\"relayHost\":\"mx.acme.test\"}",
                "{\"hostname\":\"mail.acme.test\",\"relayHost\":\"mx;rm -rf /\"}",
                "{\"hostname\":\"mail.acme.test\",\"relayHost\":\"mx.acme.test\",\"relayPort\":70000}",
                "{\"hostname\":\"mail.acme.test\",\"relayHost\":\"mx.acme.test\",\"smtpPort\":2525}",
                "{\"hostname\":\"mail.acme.test\",\"relayHost\":\"mx.acme.test\",\"smtpPort\":2525,\"submissionPort\":2525}")) {
            apply("acme_corp", body).andExpect(status().isBadRequest());
        }
        apply("nobody", "{\"hostname\":\"mail.acme.test\",\"relayHost\":\"mx.acme.test\"}")
                .andExpect(status().isNotFound());
        apply("Bad-Id", "{\"hostname\":\"mail.acme.test\",\"relayHost\":\"mx.acme.test\"}")
                .andExpect(status().isBadRequest());
        assertThat(jobs.started).isEmpty();
        assertThat(deployments.count()).isZero();
    }

    @Test
    void jobTheClusterRefusesLeavesAFailedRow() throws Exception {
        jobs.failStart = new IllegalStateException("HTTP 403 jobs.batch is forbidden");
        apply("acme_corp", "{\"hostname\":\"mail.acme.test\",\"relayHost\":\"mx.acme.test\"}")
                .andExpect(status().isBadGateway())
                .andExpect(jsonPath("$.status").value("FAILED"))
                .andExpect(jsonPath("$.message").value("could not start job: HTTP 403 jobs.batch is forbidden"));
    }

    @Test
    void deleteDeploymentTearsDownAndKeepsTheCustomer() throws Exception {
        readyDeployment("acme_corp");
        mvc.perform(delete("/admin/v1/tenants/acme_corp/deployment").header("X-API-Key", ADMIN))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.status").value("REMOVING"))
                .andExpect(jsonPath("$.deleteCustomer").value(false));
        assertThat(jobs.last().action()).isEqualTo(ProvisioningJobs.Action.DOWN);
        jobs.finish(Phase.SUCCEEDED, "removed");
        service.reconcile();
        assertThat(deployments.existsById("acme_corp")).isFalse();
        assertThat(customers.existsById("acme_corp")).isTrue();
        assertThat(schemas.schemaExists("acme_corp")).isTrue();
        mvc.perform(delete("/admin/v1/tenants/acme_corp/deployment").header("X-API-Key", ADMIN))
                .andExpect(status().isNotFound());
    }

    @Test
    void customerDeleteTearsDownThenRemovesStorageKeysAndRow() throws Exception {
        readyDeployment("acme_corp");
        tenantKeys.issue("acme_corp", "proxy");
        mvc.perform(delete("/api/v1/customers/acme_corp").header("X-API-Key", ADMIN))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.status").value("REMOVING"))
                .andExpect(jsonPath("$.deleteCustomer").value(true));
        // nothing is dropped until the proxy is gone
        assertThat(customers.existsById("acme_corp")).isTrue();
        assertThat(schemas.schemaExists("acme_corp")).isTrue();

        jobs.finish(Phase.FAILED, "nlb: listener in use");
        service.reconcile();
        assertStatus("acme_corp", "REMOVE_FAILED");
        assertThat(customers.existsById("acme_corp")).isTrue();

        // retry
        mvc.perform(delete("/api/v1/customers/acme_corp").header("X-API-Key", ADMIN))
                .andExpect(status().isAccepted());
        jobs.finish(Phase.SUCCEEDED, "removed");
        service.reconcile();
        assertThat(deployments.existsById("acme_corp")).isFalse();
        assertThat(customers.existsById("acme_corp")).isFalse();
        assertThat(schemas.schemaExists("acme_corp")).isFalse();
        assertThat(keyRepo.findAll()).noneMatch(k -> k.getCustomerId().equals("acme_corp"));
    }

    @Test
    void customerWithoutDeploymentIsStillDeletedAtOnce() throws Exception {
        mvc.perform(delete("/api/v1/customers/globex").header("X-API-Key", ADMIN))
                .andExpect(status().isNoContent());
        assertThat(customers.existsById("globex")).isFalse();
    }

    @Test
    void provisionerKeyCanOnlyIssueTenantKeys() throws Exception {
        mvc.perform(post("/admin/v1/tenants/acme_corp/api-keys").header("X-API-Key", PROVISIONER)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"description\":\"smtp-proxy-acme-corp\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.key").exists());
        mvc.perform(get("/api/v1/me").header("X-API-Key", PROVISIONER))
                .andExpect(jsonPath("$.role").value("PROVISIONER"));
        for (var req : List.of(
                get("/admin/v1/tenants/acme_corp/api-keys"),
                get("/admin/v1/deployments"),
                put("/admin/v1/tenants/acme_corp/deployment").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"hostname\":\"mail.acme.test\",\"relayHost\":\"mx.acme.test\"}"),
                get("/api/v1/policies/acme_corp"),
                get("/api/v1/customers"),
                post("/admin/v1/tenants/newco"))) {
            mvc.perform(req.header("X-API-Key", PROVISIONER)).andExpect(status().isForbidden());
        }
    }

    @Test
    void tenantKeyCannotTouchDeployments() throws Exception {
        String key = tenantKeys.issue("acme_corp", "proxy").plaintextKey();
        mvc.perform(get("/admin/v1/tenants/acme_corp/deployment").header("X-API-Key", key))
                .andExpect(status().isForbidden());
        mvc.perform(put("/admin/v1/tenants/acme_corp/deployment").header("X-API-Key", key)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"hostname\":\"mail.acme.test\",\"relayHost\":\"mx.acme.test\"}"))
                .andExpect(status().isForbidden());
    }

    // ---- helpers ----

    private void readyDeployment(String id) throws Exception {
        apply(id, "{\"hostname\":\"mail.example.test\",\"relayHost\":\"mx.example.test\"}")
                .andExpect(status().isAccepted());
        jobs.finish(Phase.SUCCEEDED, "ready");
        service.reconcile();
        assertStatus(id, "READY");
    }

    private void assertStatus(String id, String expected) {
        assertThat(deployments.findById(id)).get()
                .extracting(d -> d.getStatus().name()).isEqualTo(expected);
    }

    private org.springframework.test.web.servlet.ResultActions apply(String id, String body) throws Exception {
        return mvc.perform(put("/admin/v1/tenants/{id}/deployment", id).header("X-API-Key", ADMIN)
                .contentType(MediaType.APPLICATION_JSON).content(body));
    }

    private void createCustomer(String id) throws Exception {
        mvc.perform(put("/api/v1/customers/{id}", id).header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"displayName\":\"T\",\"contactEmail\":\"ops@example.com\"}"))
                .andExpect(status().isCreated());
    }
}
