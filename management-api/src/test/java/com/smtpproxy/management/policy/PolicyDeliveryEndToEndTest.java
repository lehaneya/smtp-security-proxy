package com.smtpproxy.management.policy;

import com.smtpproxy.management.apikey.TenantApiKeyService;
import com.smtpproxy.management.customer.CustomerRepository;
import com.smtpproxy.management.multitenancy.TenantSchemaService;
import com.smtpproxy.policy.PolicyHolder;
import com.smtpproxy.policy.PolicyRefreshService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Policy delivery as it runs in production: a policy PUT to the management API is fetched by
 * the proxy's {@link PolicyRefreshService} over real HTTP, authenticated with that tenant's
 * own API key (the operator key is only used to set the tenant up).
 * Guards against the proxy and API drifting apart on auth or on the served format.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Testcontainers
class PolicyDeliveryEndToEndTest {

    private static final String KEY = "e2e-key";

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
        registry.add("management.api.key", () -> KEY);
    }

    @LocalServerPort int port;
    @Autowired CustomerRepository customerRepo;
    @Autowired TenantSchemaService tenantSchemaService;
    @Autowired TenantApiKeyService tenantKeys;

    private final HttpClient http = HttpClient.newHttpClient();

    @BeforeEach
    void cleanDatabase() {
        for (String schema : tenantSchemaService.listExistingTenantSchemas()) {
            tenantSchemaService.dropSchema(schema.substring("tenant_".length()));
        }
        customerRepo.deleteAll();
    }

    @Test
    void proxyLoadsYamlPolicyFromApiThenGets304() throws Exception {
        String customerId = "e2e_yaml";
        createCustomer(customerId);
        putPolicy(customerId, "application/yaml", """
                # YAML is the documented format; the proxy must load it as served
                customerId: e2e_yaml
                version: 7
                relay: { upstreamHost: mx.example.com, upstreamPort: 2525, requireStartTls: true }
                rules:
                  - name: block-malware
                    condition: MALWARE_FOUND
                    action: REJECT
                """);

        PolicyHolder holder = new PolicyHolder(null);
        PolicyRefreshService service = new PolicyRefreshService(
                holder, policyUrl(customerId), tenantKey(customerId), null, Duration.ofSeconds(60));

        service.refreshNow();
        assertThat(holder.current()).isNotNull();
        assertThat(holder.current().customerId()).isEqualTo(customerId);
        assertThat(holder.current().version()).isEqualTo(7);
        assertThat(holder.current().relay().upstreamHost()).isEqualTo("mx.example.com");
        assertThat(holder.current().rules()).hasSize(1);

        // Unchanged policy: the ETag'd poll gets a 304 and keeps the same instance.
        var loaded = holder.current();
        service.refreshNow();
        assertThat(holder.current()).isSameAs(loaded);
    }

    @Test
    void proxyReportsTheApiVersionAndPicksUpARestore() throws Exception {
        String customerId = "e2e_restore";
        createCustomer(customerId);
        putPolicy(customerId, "application/yaml", "customerId: e2e_restore\nversion: 7\nrules: []\n");
        putPolicy(customerId, "application/yaml", """
                customerId: e2e_restore
                version: 8
                rules:
                  - name: block-malware
                    condition: MALWARE_FOUND
                    action: REJECT
                """);

        PolicyHolder holder = new PolicyHolder(null);
        PolicyRefreshService service = new PolicyRefreshService(
                holder, policyUrl(customerId), tenantKey(customerId), null, Duration.ofSeconds(60));
        assertThat(service.appliedVersion()).isZero();
        service.refreshNow();
        // The API's own counter (2nd PUT), not the body's "version: 8".
        assertThat(service.appliedVersion()).isEqualTo(2);
        assertThat(holder.current().rules()).hasSize(1);

        send(HttpRequest.newBuilder(URI.create(policyUrl(customerId) + "/versions/1/restore"))
                .header("X-API-Key", KEY)
                .POST(HttpRequest.BodyPublishers.noBody()), 200);
        service.refreshNow();
        assertThat(service.appliedVersion()).isEqualTo(3);
        assertThat(holder.current().version()).isEqualTo(7);
        assertThat(holder.current().rules()).isEmpty();
    }

    @Test
    void proxyLoadsJsonPolicyFromApi() throws Exception {
        String customerId = "e2e_json";
        createCustomer(customerId);
        putPolicy(customerId, "application/json",
                "{\"customerId\":\"e2e_json\",\"version\":3,\"rules\":[]}");

        PolicyHolder holder = new PolicyHolder(null);
        new PolicyRefreshService(holder, policyUrl(customerId), tenantKey(customerId), null, Duration.ofSeconds(60))
                .refreshNow();

        assertThat(holder.current()).isNotNull();
        assertThat(holder.current().version()).isEqualTo(3);
    }

    @Test
    void proxyWithWrongKeyLoadsNothing() throws Exception {
        String customerId = "e2e_auth";
        createCustomer(customerId);
        putPolicy(customerId, "application/yaml", "customerId: e2e_auth\nversion: 1\n");

        PolicyHolder holder = new PolicyHolder(null);
        new PolicyRefreshService(holder, policyUrl(customerId), "wrong-key", null, Duration.ofSeconds(60))
                .refreshNow();

        assertThat(holder.current()).isNull();
    }

    @Test
    void proxyWithAnotherTenantsKeyLoadsNothing() throws Exception {
        createCustomer("e2e_mine");
        putPolicy("e2e_mine", "application/yaml", "customerId: e2e_mine\nversion: 1\n");
        createCustomer("e2e_other");

        PolicyHolder holder = new PolicyHolder(null);
        new PolicyRefreshService(holder, policyUrl("e2e_mine"), tenantKey("e2e_other"), null,
                Duration.ofSeconds(60)).refreshNow();

        assertThat(holder.current()).isNull();
    }

    private String tenantKey(String customerId) {
        return tenantKeys.issue(customerId, "e2e").plaintextKey();
    }

    private String policyUrl(String customerId) {
        return "http://localhost:" + port + "/api/v1/policies/" + customerId;
    }

    private void createCustomer(String customerId) throws Exception {
        send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/v1/customers/" + customerId))
                .header("X-API-Key", KEY)
                .header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString(
                        "{\"displayName\":\"E2E\",\"contactEmail\":\"ops@example.com\"}")), 201);
    }

    private void putPolicy(String customerId, String contentType, String body) throws Exception {
        send(HttpRequest.newBuilder(URI.create(policyUrl(customerId)))
                .header("X-API-Key", KEY)
                .header("Content-Type", contentType)
                .PUT(HttpRequest.BodyPublishers.ofString(body)), 200);
    }

    private void send(HttpRequest.Builder request, int expectedStatus) throws Exception {
        HttpResponse<String> resp = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        assertThat(resp.statusCode()).as(resp.body()).isEqualTo(expectedStatus);
    }
}
