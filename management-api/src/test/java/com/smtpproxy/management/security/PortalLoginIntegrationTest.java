package com.smtpproxy.management.security;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.smtpproxy.management.apikey.TenantApiKeyService;
import com.smtpproxy.management.customer.CustomerRepository;
import com.smtpproxy.management.multitenancy.TenantSchemaService;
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
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.time.Instant;
import java.util.List;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Phase 9a: portal logins (operator and customer users) alongside the API keys. */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class PortalLoginIntegrationTest {

    private static final String ADMIN = "admin-key";
    private static final String ISSUER = "https://idp.test/pool";
    private static final String CLIENT = "portal-client";
    private static final RSAKey SIGNING = rsa("good");
    private static final RSAKey FOREIGN = rsa("foreign");

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("smtp_proxy")
            .withUsername("smtp_proxy")
            .withPassword("smtp_proxy");

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("management.api.key", () -> ADMIN);
    }

    /** The production validators over a local key, instead of fetching keys from an issuer. */
    @TestConfiguration
    static class LocalIssuer {
        @Bean @Primary
        PortalJwtDecoderHolder testDecoder() throws Exception {
            NimbusJwtDecoder d = NimbusJwtDecoder.withPublicKey(SIGNING.toRSAPublicKey()).build();
            d.setJwtValidator(PortalJwtConfig.validator(ISSUER, List.of(CLIENT)));
            return new PortalJwtDecoderHolder(d);
        }
    }

    @Autowired MockMvc mvc;
    @Autowired CustomerRepository customerRepo;
    @Autowired TenantSchemaService tenantSchemaService;
    @Autowired TenantApiKeyService tenantKeys;

    @BeforeEach
    void clean() throws Exception {
        for (String schema : tenantSchemaService.listExistingTenantSchemas()) {
            tenantSchemaService.dropSchema(schema.substring("tenant_".length()));
        }
        customerRepo.deleteAll();
        createCustomer("acme", ADMIN_KEY);
        createCustomer("globex", ADMIN_KEY);
    }

    // ---- roles ----

    @Test
    void customerUserManagesOwnPolicyAndIsRecordedAsActor() throws Exception {
        String alice = customer("acme", "alice@acme.test");
        // A portal login must say what it is replacing (9c): no precondition is 428.
        mvc.perform(put("/api/v1/policies/acme").with(bearer(alice))
                        .contentType("application/yaml").content(yaml("acme")))
                .andExpect(status().isPreconditionRequired())
                .andExpect(jsonPath("$.detail").value(org.hamcrest.Matchers.containsString("If-Match")));
        String etag = mvc.perform(put("/api/v1/policies/acme").with(bearer(alice))
                        .header("If-None-Match", "*")
                        .contentType("application/yaml").content(yaml("acme")))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Policy-Version", "1"))
                .andReturn().getResponse().getHeader("ETag");
        mvc.perform(get("/api/v1/policies/acme").with(bearer(alice))).andExpect(status().isOk());
        mvc.perform(post("/api/v1/policies/acme/validate").with(bearer(alice))
                        .contentType("application/yaml").content(yaml("acme")))
                .andExpect(status().isOk());
        mvc.perform(get("/api/v1/policies/acme/versions/1").with(bearer(alice))).andExpect(status().isOk());
        mvc.perform(post("/api/v1/policies/acme/versions/1/restore").with(bearer(alice)))
                .andExpect(status().isPreconditionRequired());
        mvc.perform(post("/api/v1/policies/acme/versions/1/restore").with(bearer(alice)).header("If-Match", etag))
                .andExpect(status().isOk());
        mvc.perform(get("/api/v1/policies/acme/versions").with(bearer(alice))
                        // X-Actor is for the shared operator key only; a login is always itself.
                        .header("X-Actor", "mallory"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].actor").value("user:alice@acme.test"))
                .andExpect(jsonPath("$.content[1].actor").value("user:alice@acme.test"));
        mvc.perform(get("/api/v1/customers/acme").with(bearer(alice)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.customerId").value("acme"));
    }

    @Test
    void customerUserManagesOwnSmtpUsers() throws Exception {
        String alice = customer("acme", "alice@acme.test");
        mvc.perform(post("/api/v1/customers/acme/smtp-users").with(bearer(alice))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"username\":\"scanner@acme.test\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.password").exists());
        mvc.perform(get("/api/v1/customers/acme/smtp-users").with(bearer(alice)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].username").value("scanner@acme.test"));
        mvc.perform(put("/api/v1/customers/acme/smtp-users/scanner@acme.test/password").with(bearer(alice))
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isOk());
        // The hashes are for the tenant's proxy only.
        mvc.perform(get("/api/v1/customers/acme/smtp-users/credentials").with(bearer(alice)))
                .andExpect(status().isForbidden());
        mvc.perform(delete("/api/v1/customers/acme/smtp-users/scanner@acme.test").with(bearer(alice)))
                .andExpect(status().isNoContent());
    }

    @Test
    void customerUserCannotTouchAnotherTenant() throws Exception {
        mvc.perform(put("/api/v1/policies/globex").header("X-API-Key", ADMIN)
                        .contentType("application/yaml").content(yaml("globex")))
                .andExpect(status().isOk());
        String alice = customer("acme", "alice@acme.test");
        for (MockHttpServletRequestBuilder req : List.of(
                get("/api/v1/policies/globex"),
                get("/api/v1/policies/globex/versions"),
                get("/api/v1/policies/globex/versions/1"),
                post("/api/v1/policies/globex/versions/1/restore"),
                put("/api/v1/policies/globex").contentType("application/yaml").content(yaml("globex")),
                post("/api/v1/policies/globex/validate").contentType("application/yaml").content(yaml("globex")),
                get("/api/v1/customers/globex"),
                get("/api/v1/customers/globex/smtp-users"),
                post("/api/v1/customers/globex/smtp-users").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"x@acme.test\"}"),
                delete("/api/v1/customers/globex/smtp-users/x@acme.test"))) {
            mvc.perform(req.with(bearer(alice))).andExpect(status().isForbidden());
        }
        // globex is unchanged
        mvc.perform(get("/api/v1/policies/globex/versions").header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.page.totalElements").value(1));
    }

    @Test
    void customerUserCannotProvisionOrSeeOtherCustomers() throws Exception {
        String alice = customer("acme", "alice@acme.test");
        for (MockHttpServletRequestBuilder req : List.of(
                get("/api/v1/customers"),
                put("/api/v1/customers/acme").contentType(MediaType.APPLICATION_JSON).content(CUSTOMER_BODY),
                put("/api/v1/customers/newco").contentType(MediaType.APPLICATION_JSON).content(CUSTOMER_BODY),
                delete("/api/v1/customers/acme"),
                delete("/api/v1/policies/acme"),
                post("/admin/v1/tenants/newco"),
                delete("/admin/v1/tenants/acme"),
                get("/admin/v1/tenants/acme/api-keys"),
                post("/admin/v1/tenants/acme/api-keys").contentType(MediaType.APPLICATION_JSON).content("{}"))) {
            mvc.perform(req.with(bearer(alice))).andExpect(status().isForbidden());
        }
        assertThat(customerRepo.existsById("newco")).isFalse();
        assertThat(customerRepo.existsById("acme")).isTrue();
    }

    @Test
    void operatorUserHasOperatorRightsAndIsNamedInHistory() throws Exception {
        String bob = token(c -> c.subject("sub-bob").claim("username", "bob@ops.test")
                .claim("cognito:groups", List.of("operators")));
        createCustomer("initech", bob);
        mvc.perform(get("/api/v1/customers").with(bearer(bob)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.page.totalElements").value(3));
        mvc.perform(put("/api/v1/policies/globex").with(bearer(bob)).header("X-Actor", "mallory")
                        .header("If-None-Match", "*")
                        .contentType("application/yaml").content(yaml("globex")))
                .andExpect(status().isOk());
        mvc.perform(get("/api/v1/policies/globex/versions").with(bearer(bob)))
                .andExpect(jsonPath("$.content[0].actor").value("operator:bob@ops.test"));
        mvc.perform(get("/admin/v1/tenants/acme/api-keys").with(bearer(bob))).andExpect(status().isOk());
    }

    @Test
    void operatorGroupWinsOverACustomerClaim() throws Exception {
        String both = token(c -> c.subject("s").claim("username", "carol")
                .claim("customer_id", "acme").claim("cognito:groups", List.of("operators", "x")));
        mvc.perform(get("/api/v1/me").with(bearer(both)))
                .andExpect(jsonPath("$.role").value("OPERATOR"))
                .andExpect(jsonPath("$.customerId").doesNotExist());
    }

    @Test
    void tokenWithoutGroupOrValidCustomerIsAllowedNothing() throws Exception {
        String nobody = token(c -> c.subject("sub-n").claim("username", "nobody"));
        String badClaim = token(c -> c.subject("sub-b").claim("username", "bad").claim("customer_id", "../acme"));
        for (String t : List.of(nobody, badClaim)) {
            mvc.perform(get("/api/v1/me").with(bearer(t)))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.role").value("NONE"));
            mvc.perform(get("/api/v1/policies/acme").with(bearer(t))).andExpect(status().isForbidden());
            mvc.perform(get("/api/v1/customers").with(bearer(t))).andExpect(status().isForbidden());
        }
    }

    @Test
    void meDescribesEachKindOfCaller() throws Exception {
        mvc.perform(get("/api/v1/me").with(bearer(customer("acme", "alice@acme.test"))))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.role").value("CUSTOMER"))
                .andExpect(jsonPath("$.customerId").value("acme"))
                .andExpect(jsonPath("$.username").value("alice@acme.test"));
        mvc.perform(get("/api/v1/me").header("X-API-Key", ADMIN))
                .andExpect(jsonPath("$.role").value("OPERATOR"));
        String key = tenantKeys.issue("acme", "proxy").plaintextKey();
        mvc.perform(get("/api/v1/me").header("X-API-Key", key))
                .andExpect(jsonPath("$.role").value("TENANT_KEY"))
                .andExpect(jsonPath("$.customerId").value("acme"));
        mvc.perform(get("/api/v1/me")).andExpect(status().is4xxClientError());
    }

    @Test
    void tenantKeyRulesAreUnchanged() throws Exception {
        mvc.perform(put("/api/v1/policies/acme").header("X-API-Key", ADMIN)
                        .contentType("application/yaml").content(yaml("acme")))
                .andExpect(status().isOk());
        String key = tenantKeys.issue("acme", "proxy").plaintextKey();
        mvc.perform(get("/api/v1/policies/acme").header("X-API-Key", key)).andExpect(status().isOk());
        mvc.perform(get("/api/v1/customers/acme/smtp-users/credentials").header("X-API-Key", key))
                .andExpect(status().isOk());
        // Customer-user rights are not tenant-key rights.
        mvc.perform(put("/api/v1/policies/acme").header("X-API-Key", key)
                        .contentType("application/yaml").content(yaml("acme")))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/customers/acme/smtp-users").header("X-API-Key", key))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/policies/globex").header("X-API-Key", key)).andExpect(status().isForbidden());
    }

    // ---- token validation ----

    @Test
    void cognitoAccessTokenWithClientIdAndNoAudienceIsAccepted() throws Exception {
        String t = token(c -> c.audience(List.of()).claim("client_id", CLIENT)
                .subject("s").claim("username", "alice").claim("customer_id", "acme"));
        mvc.perform(get("/api/v1/me").with(bearer(t))).andExpect(jsonPath("$.role").value("CUSTOMER"));
    }

    @Test
    void invalidTokensAre401() throws Exception {
        Instant now = Instant.now();
        List<String> bad = List.of(
                token(c -> c.audience(List.of("other-app")).claim("customer_id", "acme")),
                token(c -> c.audience(List.of()).claim("client_id", "other-app").claim("customer_id", "acme")),
                token(c -> c.issuer("https://evil.test").claim("customer_id", "acme")),
                token(c -> c.issuedAt(now.minusSeconds(7200)).expiresAt(now.minusSeconds(3600))
                        .claim("customer_id", "acme")),
                sign(FOREIGN, base().claim("customer_id", "acme").build()),
                "not-a-jwt");
        for (String t : bad) {
            mvc.perform(get("/api/v1/policies/acme").with(bearer(t)))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().exists("WWW-Authenticate"));
        }
    }

    @Test
    void keyAndBearerTogetherAreRefused() throws Exception {
        mvc.perform(get("/api/v1/customers").header("X-API-Key", ADMIN)
                        .with(bearer(customer("acme", "alice"))))
                .andExpect(status().isBadRequest());
    }

    @Test
    void issuerWithoutAudiencesFailsStartup() {
        PortalJwtProperties props = new PortalJwtProperties(ISSUER, null, List.of(), null, null, null, null);
        assertThatThrownBy(() -> new PortalJwtConfig().portalJwtDecoder(props))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("audiences");
        assertThat(new PortalJwtConfig().portalJwtDecoder(
                new PortalJwtProperties("", null, null, null, null, null, null)).decoder()).isNull();
    }

    // ---- helpers ----

    private static final String ADMIN_KEY = "key:" + ADMIN;
    private static final String CUSTOMER_BODY = "{\"displayName\":\"T\",\"contactEmail\":\"ops@example.com\"}";

    /** {@code auth} is a bearer token, or {@code key:<api key>}. */
    private void createCustomer(String id, String auth) throws Exception {
        MockHttpServletRequestBuilder req = put("/api/v1/customers/{id}", id)
                .contentType(MediaType.APPLICATION_JSON).content(CUSTOMER_BODY);
        req = auth.startsWith("key:") ? req.header("X-API-Key", auth.substring(4)) : req.with(bearer(auth));
        mvc.perform(req).andExpect(status().isCreated());
    }

    private static String yaml(String customerId) {
        return """
                # kept verbatim
                customerId: %s
                version: 1
                rules:
                  - name: block-malware
                    condition: MALWARE_FOUND
                    action: REJECT
                """.formatted(customerId);
    }

    private static org.springframework.test.web.servlet.request.RequestPostProcessor bearer(String token) {
        return r -> { r.addHeader("Authorization", "Bearer " + token); return r; };
    }

    private static String customer(String customerId, String username) {
        return token(c -> c.subject("sub-" + username).claim("username", username).claim("customer_id", customerId));
    }

    private static JwtClaimsSet.Builder base() {
        Instant now = Instant.now();
        return JwtClaimsSet.builder().issuer(ISSUER).audience(List.of(CLIENT)).subject("sub")
                .issuedAt(now).expiresAt(now.plusSeconds(600));
    }

    private static String token(Consumer<JwtClaimsSet.Builder> customize) {
        JwtClaimsSet.Builder b = base();
        customize.accept(b);
        return sign(SIGNING, b.build());
    }

    private static String sign(RSAKey key, JwtClaimsSet claims) {
        NimbusJwtEncoder enc = new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(key)));
        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256).keyId(key.getKeyID()).build();
        return enc.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
    }

    private static RSAKey rsa(String kid) {
        try {
            return new RSAKeyGenerator(2048).keyID(kid).generate();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
