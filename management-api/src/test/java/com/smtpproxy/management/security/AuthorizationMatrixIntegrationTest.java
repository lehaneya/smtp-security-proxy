package com.smtpproxy.management.security;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.smtpproxy.management.apikey.TenantApiKeyService;
import com.smtpproxy.management.customer.CustomerRepository;
import com.smtpproxy.management.multitenancy.TenantSchemaService;
import com.smtpproxy.management.security.PortalJwtConfig.PortalJwtDecoderHolder;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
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
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Test plan API-AUTHZ: every endpoint × every kind of caller.
 *
 * <p>Each row of {@link #MATRIX} names an endpoint and the callers allowed through. An allowed
 * caller may still get 4xx/5xx from the endpoint itself (404, 409, 428, 502 …); what matters
 * here is that it is not 401/403, and that every other caller is. Requests target tenant
 * {@code acme}; the "other" callers belong to tenant {@code globex}.
 *
 * <p>{@link #everyEndpointIsInTheMatrix()} fails when a controller gains an endpoint that has
 * no row here, so new endpoints can't skip the authorization review.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class AuthorizationMatrixIntegrationTest {

    private static final String ADMIN = "admin-key";
    private static final String READER = "reader-key";
    private static final String PROVISIONER = "provisioner-key";
    private static final String ISSUER = "https://idp.test/pool";
    private static final String CLIENT = "portal-client";
    private static final RSAKey SIGNING = rsa();

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("smtp_proxy")
            .withUsername("smtp_proxy")
            .withPassword("smtp_proxy");

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("spring.datasource.url", postgres::getJdbcUrl);
        r.add("spring.datasource.username", postgres::getUsername);
        r.add("spring.datasource.password", postgres::getPassword);
        r.add("management.api.key", () -> ADMIN);
        r.add("management.api.policy-reader-key", () -> READER);
        r.add("management.api.provisioner-key", () -> PROVISIONER);
    }

    @TestConfiguration
    static class LocalIssuer {
        @Bean @Primary
        PortalJwtDecoderHolder testDecoder() throws Exception {
            NimbusJwtDecoder d = NimbusJwtDecoder.withPublicKey(SIGNING.toRSAPublicKey()).build();
            d.setJwtValidator(PortalJwtConfig.validator(ISSUER, List.of(CLIENT)));
            return new PortalJwtDecoderHolder(d);
        }
    }

    /** Kinds of caller. */
    enum Caller {
        OPERATOR_KEY, OPERATOR_LOGIN, CUSTOMER_OWN, CUSTOMER_OTHER, TENANT_KEY_OWN,
        TENANT_KEY_OTHER, POLICY_READER, PROVISIONER, NO_ROLE_LOGIN, ANONYMOUS
    }

    private static final Set<Caller> ALL = EnumSet.allOf(Caller.class);
    private static final Set<Caller> AUTHENTICATED = EnumSet.complementOf(EnumSet.of(Caller.ANONYMOUS));
    private static final Set<Caller> OPERATOR = EnumSet.of(Caller.OPERATOR_KEY, Caller.OPERATOR_LOGIN);
    private static final Set<Caller> OPERATOR_OR_OWN_USER =
            EnumSet.of(Caller.OPERATOR_KEY, Caller.OPERATOR_LOGIN, Caller.CUSTOMER_OWN);

    private static Set<Caller> plus(Set<Caller> base, Caller... more) {
        EnumSet<Caller> s = EnumSet.copyOf(base);
        s.addAll(List.of(more));
        return s;
    }

    /** One endpoint: its mapping as the controller declares it, a concrete request, who may call it. */
    record Row(HttpMethod method, String pattern, String path, String body, Set<Caller> allowed) {
        String key() { return method + " " + pattern; }
    }

    private static Row row(HttpMethod m, String pattern, String path, Set<Caller> allowed) {
        return new Row(m, pattern, path, null, allowed);
    }

    private static Row row(HttpMethod m, String pattern, String path, String body, Set<Caller> allowed) {
        return new Row(m, pattern, path, body, allowed);
    }

    private static final String QID = UUID.randomUUID().toString();
    private static final String BULK = "{\"ids\":[\"" + QID + "\"]}";
    private static final String CUSTOMER_JSON = "{\"displayName\":\"T\",\"contactEmail\":\"ops@example.com\"}";
    private static final String POLICY_YAML = "customerId: acme\nversion: 1\nrules: []\n";

    private static final List<Row> MATRIX = List.of(
            row(HttpMethod.GET, "/api/v1/me", "/api/v1/me", AUTHENTICATED),
            row(HttpMethod.GET, "/api/v1/schemas/customer-policy", "/api/v1/schemas/customer-policy", ALL),

            // customers
            row(HttpMethod.GET, "/api/v1/customers", "/api/v1/customers", OPERATOR),
            row(HttpMethod.GET, "/api/v1/customers/{customerId}", "/api/v1/customers/acme", OPERATOR_OR_OWN_USER),
            row(HttpMethod.PUT, "/api/v1/customers/{customerId}", "/api/v1/customers/acme", CUSTOMER_JSON, OPERATOR),
            row(HttpMethod.DELETE, "/api/v1/customers/{customerId}", "/api/v1/customers/acme", OPERATOR),
            row(HttpMethod.GET, "/api/v1/customers/{customerId}/audit", "/api/v1/customers/acme/audit",
                    OPERATOR_OR_OWN_USER),
            // ai-gateway (10a) verifies the key a proxy presented: that key alone passes.
            row(HttpMethod.GET, "/api/v1/customers/{customerId}/key-check", "/api/v1/customers/acme/key-check",
                    EnumSet.of(Caller.TENANT_KEY_OWN)),
            // AI usage (10e): the gateway reads and reports with the tenant key; the portal reads.
            row(HttpMethod.GET, "/api/v1/customers/{customerId}/ai-usage", "/api/v1/customers/acme/ai-usage",
                    plus(OPERATOR_OR_OWN_USER, Caller.TENANT_KEY_OWN)),
            row(HttpMethod.POST, "/api/v1/customers/{customerId}/ai-usage", "/api/v1/customers/acme/ai-usage",
                    "{\"inputTokens\":1,\"outputTokens\":1}", EnumSet.of(Caller.TENANT_KEY_OWN)),
            row(HttpMethod.PUT, "/admin/v1/tenants/{customerId}/ai-plan", "/admin/v1/tenants/acme/ai-plan",
                    "{\"tier\":\"matrix\",\"monthlyTokens\":1000}", OPERATOR),
            // Sender history (#96): the proxy asks and reports; people read the counts and erase.
            row(HttpMethod.POST, "/api/v1/customers/{customerId}/sender-history/lookup",
                    "/api/v1/customers/acme/sender-history/lookup",
                    "{\"sender\":\"a@b.test\",\"recipients\":[\"c@example.com\"]}", EnumSet.of(Caller.TENANT_KEY_OWN)),
            row(HttpMethod.POST, "/api/v1/customers/{customerId}/sender-history/observations",
                    "/api/v1/customers/acme/sender-history/observations",
                    "{\"external\":[\"a@b.test\"],\"internal\":[\"c@example.com\"]}", EnumSet.of(Caller.TENANT_KEY_OWN)),
            row(HttpMethod.GET, "/api/v1/customers/{customerId}/sender-history", "/api/v1/customers/acme/sender-history",
                    OPERATOR_OR_OWN_USER),
            row(HttpMethod.DELETE, "/api/v1/customers/{customerId}/sender-history", "/api/v1/customers/acme/sender-history",
                    OPERATOR_OR_OWN_USER),

            // policies
            row(HttpMethod.GET, "/api/v1/policies/{customerId}", "/api/v1/policies/acme",
                    plus(OPERATOR_OR_OWN_USER, Caller.TENANT_KEY_OWN, Caller.POLICY_READER)),
            row(HttpMethod.PUT, "/api/v1/policies/{customerId}", "/api/v1/policies/acme", POLICY_YAML,
                    OPERATOR_OR_OWN_USER),
            row(HttpMethod.DELETE, "/api/v1/policies/{customerId}", "/api/v1/policies/acme", OPERATOR),
            row(HttpMethod.POST, "/api/v1/policies/{customerId}/validate", "/api/v1/policies/acme/validate",
                    POLICY_YAML, OPERATOR_OR_OWN_USER),
            row(HttpMethod.GET, "/api/v1/policies/{customerId}/status", "/api/v1/policies/acme/status",
                    OPERATOR_OR_OWN_USER),
            row(HttpMethod.GET, "/api/v1/policies/{customerId}/versions", "/api/v1/policies/acme/versions",
                    OPERATOR_OR_OWN_USER),
            row(HttpMethod.GET, "/api/v1/policies/{customerId}/versions/{version}",
                    "/api/v1/policies/acme/versions/1", OPERATOR_OR_OWN_USER),
            row(HttpMethod.POST, "/api/v1/policies/{customerId}/versions/{version}/restore",
                    "/api/v1/policies/acme/versions/1/restore", OPERATOR_OR_OWN_USER),
            row(HttpMethod.POST, "/api/v1/policies/{customerId}/webhook/test",
                    "/api/v1/policies/acme/webhook/test", OPERATOR_OR_OWN_USER),
            // A loopback host is refused before any connection, so the matrix never probes the network.
            row(HttpMethod.POST, "/api/v1/policies/{customerId}/relay/pqc-check",
                    "/api/v1/policies/acme/relay/pqc-check", "{\"host\":\"127.0.0.1\"}", OPERATOR_OR_OWN_USER),

            // SMTP users
            row(HttpMethod.GET, "/api/v1/customers/{customerId}/smtp-users",
                    "/api/v1/customers/acme/smtp-users", OPERATOR_OR_OWN_USER),
            row(HttpMethod.POST, "/api/v1/customers/{customerId}/smtp-users",
                    "/api/v1/customers/acme/smtp-users", "{\"username\":\"scanner@acme.test\"}",
                    OPERATOR_OR_OWN_USER),
            row(HttpMethod.GET, "/api/v1/customers/{customerId}/smtp-users/credentials",
                    "/api/v1/customers/acme/smtp-users/credentials", plus(OPERATOR, Caller.TENANT_KEY_OWN)),
            row(HttpMethod.PUT, "/api/v1/customers/{customerId}/smtp-users/{username}/password",
                    "/api/v1/customers/acme/smtp-users/scanner@acme.test/password", "{}", OPERATOR_OR_OWN_USER),
            row(HttpMethod.DELETE, "/api/v1/customers/{customerId}/smtp-users/{username}",
                    "/api/v1/customers/acme/smtp-users/scanner@acme.test", OPERATOR_OR_OWN_USER),

            // quarantine pass-through
            row(HttpMethod.GET, "/api/v1/quarantine/{customerId}", "/api/v1/quarantine/acme", OPERATOR_OR_OWN_USER),
            row(HttpMethod.GET, "/api/v1/quarantine/{customerId}/{id}", "/api/v1/quarantine/acme/" + QID,
                    OPERATOR_OR_OWN_USER),
            row(HttpMethod.GET, "/api/v1/quarantine/{customerId}/{id}/headers",
                    "/api/v1/quarantine/acme/" + QID + "/headers", OPERATOR_OR_OWN_USER),
            row(HttpMethod.POST, "/api/v1/quarantine/{customerId}/{id}/release",
                    "/api/v1/quarantine/acme/" + QID + "/release", OPERATOR_OR_OWN_USER),
            row(HttpMethod.DELETE, "/api/v1/quarantine/{customerId}/{id}", "/api/v1/quarantine/acme/" + QID,
                    OPERATOR_OR_OWN_USER),
            row(HttpMethod.POST, "/api/v1/quarantine/{customerId}/release", "/api/v1/quarantine/acme/release",
                    BULK, OPERATOR_OR_OWN_USER),
            row(HttpMethod.POST, "/api/v1/quarantine/{customerId}/delete", "/api/v1/quarantine/acme/delete",
                    BULK, OPERATOR_OR_OWN_USER),

            // operator surface
            row(HttpMethod.GET, "/admin/v1/audit", "/admin/v1/audit", OPERATOR),
            row(HttpMethod.GET, "/admin/v1/tenants", "/admin/v1/tenants", OPERATOR),
            row(HttpMethod.POST, "/admin/v1/tenants/{customerId}", "/admin/v1/tenants/acme", OPERATOR),
            row(HttpMethod.DELETE, "/admin/v1/tenants/{customerId}", "/admin/v1/tenants/acme", OPERATOR),
            row(HttpMethod.GET, "/admin/v1/tenants/{customerId}/api-keys", "/admin/v1/tenants/acme/api-keys",
                    OPERATOR),
            row(HttpMethod.POST, "/admin/v1/tenants/{customerId}/api-keys", "/admin/v1/tenants/acme/api-keys",
                    "{\"description\":\"matrix\"}", plus(OPERATOR, Caller.PROVISIONER)),
            row(HttpMethod.DELETE, "/admin/v1/tenants/{customerId}/api-keys/{keyId}",
                    "/admin/v1/tenants/acme/api-keys/" + UUID.randomUUID(), OPERATOR),
            row(HttpMethod.GET, "/admin/v1/deployments", "/admin/v1/deployments", OPERATOR),
            row(HttpMethod.GET, "/admin/v1/tenants/{customerId}/deployment",
                    "/admin/v1/tenants/acme/deployment", OPERATOR),
            row(HttpMethod.PUT, "/admin/v1/tenants/{customerId}/deployment",
                    "/admin/v1/tenants/acme/deployment", "{}", OPERATOR),
            row(HttpMethod.DELETE, "/admin/v1/tenants/{customerId}/deployment",
                    "/admin/v1/tenants/acme/deployment", OPERATOR)
    );

    @Autowired MockMvc mvc;
    @Autowired CustomerRepository customerRepo;
    @Autowired TenantSchemaService tenantSchemaService;
    @Autowired TenantApiKeyService tenantKeys;
    @Autowired @Qualifier("requestMappingHandlerMapping") RequestMappingHandlerMapping handlerMapping;

    private String tenantKeyAcme;
    private String tenantKeyGlobex;
    private boolean dirty = true;

    /** SEC-09 (#54): the old built-in operator key is just a wrong key now. */
    @Test
    void theOldDevKeyDefaultIsRefused() throws Exception {
        for (String path : List.of("/admin/v1/deployments", "/api/v1/customers", "/api/v1/policies/acme")) {
            int code = mvc.perform(MockMvcRequestBuilders.get(path).header("X-API-Key", "dev-key"))
                    .andReturn().getResponse().getStatus();
            assertThat(code).as(path).isIn(401, 403);
        }
    }

    @TestFactory
    Stream<DynamicTest> everyCallerGetsTheExpectedAnswer() {
        return MATRIX.stream().map(row -> DynamicTest.dynamicTest(row.key(), () -> {
            List<String> wrong = new ArrayList<>();
            for (Caller caller : Caller.values()) {
                if (dirty) resetFixtures();
                int code = perform(row, caller);
                boolean refused = code == 401 || code == 403;
                boolean shouldPass = row.allowed().contains(caller);
                if (shouldPass == refused) {
                    wrong.add(caller + " got " + code + (shouldPass ? " (should be let through)" : " (should be refused)"));
                }
                // A mutating call that got through may have changed the fixtures.
                if (!refused && row.method() != HttpMethod.GET) dirty = true;
            }
            assertThat(wrong).as(row.key()).isEmpty();
        }));
    }

    @Test
    void everyEndpointIsInTheMatrix() {
        Set<String> inMatrix = new TreeSet<>();
        MATRIX.forEach(r -> inMatrix.add(r.key()));

        Set<String> missing = new TreeSet<>();
        Set<String> found = new TreeSet<>();
        for (RequestMappingInfo info : handlerMapping.getHandlerMethods().keySet()) {
            Set<String> patterns = info.getPatternValues();
            Set<org.springframework.web.bind.annotation.RequestMethod> methods = info.getMethodsCondition().getMethods();
            for (String p : patterns) {
                if (p.equals("/error") || p.startsWith("/v3/api-docs") || p.startsWith("/swagger-ui")) continue;
                for (var m : methods) {
                    String key = m.name() + " " + p;
                    found.add(key);
                    if (!inMatrix.contains(key)) missing.add(key);
                }
            }
        }
        assertThat(found).as("endpoints the guard can see").hasSizeGreaterThanOrEqualTo(MATRIX.size());
        assertThat(missing).as("endpoints with no row in the authorization matrix").isEmpty();
    }

    // ---- fixtures ------------------------------------------------------------------------------

    private void resetFixtures() throws Exception {
        for (String schema : tenantSchemaService.listExistingTenantSchemas()) {
            tenantSchemaService.dropSchema(schema.substring("tenant_".length()));
        }
        customerRepo.deleteAll();
        for (String id : List.of("acme", "globex")) {
            mvc.perform(MockMvcRequestBuilders.put("/api/v1/customers/{id}", id).header("X-API-Key", ADMIN)
                            .contentType(MediaType.APPLICATION_JSON).content(CUSTOMER_JSON))
                    .andExpect(status().isCreated());
            mvc.perform(MockMvcRequestBuilders.put("/api/v1/policies/{id}", id).header("X-API-Key", ADMIN)
                            .contentType("application/yaml")
                            .content(POLICY_YAML.replace("acme", id)))
                    .andExpect(status().isOk());
        }
        tenantKeyAcme = tenantKeys.issue("acme", "matrix").plaintextKey();
        tenantKeyGlobex = tenantKeys.issue("globex", "matrix").plaintextKey();
        dirty = false;
    }

    private int perform(Row row, Caller caller) throws Exception {
        MockHttpServletRequestBuilder req = MockMvcRequestBuilders.request(row.method(), row.path());
        if (row.body() != null) {
            req.content(row.body()).contentType(row.body().startsWith("{")
                    ? MediaType.APPLICATION_JSON : MediaType.parseMediaType("application/yaml"));
        }
        switch (caller) {
            case OPERATOR_KEY -> req.header("X-API-Key", ADMIN);
            case OPERATOR_LOGIN -> req.header("Authorization", "Bearer "
                    + token(c -> c.claim("username", "op@vendor.test")
                    .claim("cognito:groups", List.of("operators"))));
            case CUSTOMER_OWN -> req.header("Authorization", "Bearer "
                    + token(c -> c.claim("username", "alice@acme.test").claim("customer_id", "acme")));
            case CUSTOMER_OTHER -> req.header("Authorization", "Bearer "
                    + token(c -> c.claim("username", "eve@globex.test").claim("customer_id", "globex")));
            case TENANT_KEY_OWN -> req.header("X-API-Key", tenantKeyAcme);
            case TENANT_KEY_OTHER -> req.header("X-API-Key", tenantKeyGlobex);
            case POLICY_READER -> req.header("X-API-Key", READER);
            case PROVISIONER -> req.header("X-API-Key", PROVISIONER);
            case NO_ROLE_LOGIN -> req.header("Authorization", "Bearer "
                    + token(c -> c.claim("username", "nobody@x.test")));
            case ANONYMOUS -> { }
        }
        return mvc.perform(req).andReturn().getResponse().getStatus();
    }

    private static String token(Consumer<JwtClaimsSet.Builder> customize) {
        Instant now = Instant.now();
        JwtClaimsSet.Builder b = JwtClaimsSet.builder().issuer(ISSUER).audience(List.of(CLIENT))
                .subject("sub-" + UUID.randomUUID()).issuedAt(now).expiresAt(now.plusSeconds(600));
        customize.accept(b);
        NimbusJwtEncoder enc = new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(SIGNING)));
        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256).keyId(SIGNING.getKeyID()).build();
        return enc.encode(JwtEncoderParameters.from(header, b.build())).getTokenValue();
    }

    private static RSAKey rsa() {
        try {
            return new RSAKeyGenerator(2048).keyID("matrix").generate();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
