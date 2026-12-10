package com.smtpproxy.management.security;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.smtpproxy.management.apikey.TenantApiKeyService;
import com.smtpproxy.management.customer.CustomerRepository;
import com.smtpproxy.management.multitenancy.TenantSchemaService;
import com.smtpproxy.management.policy.PolicySchema;
import com.smtpproxy.management.security.PortalJwtConfig.PortalJwtDecoderHolder;
import com.smtpproxy.policy.WebhookNotifier;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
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
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.containsStringIgnoringCase;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Phase 9c, the browser-facing API: CORS, the published policy schema, structured validation
 * errors, required preconditions for portal logins, the webhook test send, and the paging
 * contract on management-api's lists.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class BrowserApiIntegrationTest {

    private static final String ADMIN = "admin-key";
    private static final String ISSUER = "https://idp.test/pool";
    private static final String CLIENT = "portal-client";
    private static final String PORTAL = "https://portal.test";
    private static final RSAKey SIGNING = rsa();
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("smtp_proxy")
            .withUsername("smtp_proxy")
            .withPassword("smtp_proxy");

    /** Stands in for a customer's webhook receiver; answers whatever {@link #hookStatus} says. */
    static HttpServer hook;
    static final AtomicInteger hookStatus = new AtomicInteger(204);
    static final Map<String, String> lastHook = new ConcurrentHashMap<>();

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("management.api.key", () -> ADMIN);
        registry.add("management.cors.allowed-origins", () -> PORTAL + ", http://localhost:5173");
        // The receiver is on 127.0.0.1; WebhookTesterTest covers the refusal of internal addresses.
        registry.add("management.webhook-test.allow-private-addresses", () -> "true");
        registry.add("management.webhook-test.min-interval", () -> "PT0S");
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

    @BeforeAll
    static void startHook() throws Exception {
        hook = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        hook.createContext("/hook", ex -> {
            lastHook.put("body", new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            lastHook.put("timestamp", String.valueOf(ex.getRequestHeaders().getFirst(WebhookNotifier.TIMESTAMP_HEADER)));
            lastHook.put("signature", String.valueOf(ex.getRequestHeaders().getFirst(WebhookNotifier.SIGNATURE_HEADER)));
            int code = hookStatus.get();
            if (code == 302) ex.getResponseHeaders().add("Location", "http://127.0.0.1:1/elsewhere");
            ex.sendResponseHeaders(code, -1);
            ex.close();
        });
        hook.start();
    }

    @AfterAll
    static void stopHook() {
        hook.stop(0);
    }

    @Autowired MockMvc mvc;
    @Autowired CustomerRepository customerRepo;
    @Autowired TenantSchemaService tenantSchemaService;
    @Autowired TenantApiKeyService tenantKeys;

    private String alice;

    @BeforeEach
    void clean() throws Exception {
        for (String schema : tenantSchemaService.listExistingTenantSchemas()) {
            tenantSchemaService.dropSchema(schema.substring("tenant_".length()));
        }
        customerRepo.deleteAll();
        createCustomer("acme");
        createCustomer("globex");
        alice = customer("acme", "alice@acme.test");
        hookStatus.set(204);
        lastHook.clear();
    }

    // ---- CORS ----

    @Test
    void preflightFromThePortalIsAllowedWithTheHeadersItNeeds() throws Exception {
        mvc.perform(options("/api/v1/policies/acme")
                        .header("Origin", PORTAL)
                        .header("Access-Control-Request-Method", "PUT")
                        .header("Access-Control-Request-Headers", "authorization, content-type, if-match"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", PORTAL))
                .andExpect(header().string("Access-Control-Allow-Methods", containsString("PUT")))
                .andExpect(header().string("Access-Control-Allow-Headers", containsStringIgnoringCase("if-match")))
                .andExpect(header().string("Access-Control-Max-Age", "3600"))
                .andExpect(header().doesNotExist("Access-Control-Allow-Credentials"));

        // The second configured origin works too.
        mvc.perform(options("/admin/v1/deployments")
                        .header("Origin", "http://localhost:5173")
                        .header("Access-Control-Request-Method", "GET"))
                .andExpect(status().isOk());
    }

    @Test
    void otherOriginsAndApiKeysAreRefusedCrossOrigin() throws Exception {
        mvc.perform(options("/api/v1/policies/acme")
                        .header("Origin", "https://evil.test")
                        .header("Access-Control-Request-Method", "GET"))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
        // Keys are for machines: a browser may not send X-API-Key cross-origin.
        mvc.perform(options("/api/v1/policies/acme")
                        .header("Origin", PORTAL)
                        .header("Access-Control-Request-Method", "GET")
                        .header("Access-Control-Request-Headers", "x-api-key"))
                .andExpect(status().isForbidden());
        // An actual request from another origin is refused rather than answered without headers.
        mvc.perform(get("/api/v1/policies/acme").header("Origin", "https://evil.test").with(bearer(alice)))
                .andExpect(status().isForbidden());
    }

    @Test
    void portalCanReadTheEtagAndVersionHeaders() throws Exception {
        putAsOperator("acme", yaml("acme"));
        mvc.perform(get("/api/v1/policies/acme").header("Origin", PORTAL).with(bearer(alice)))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", PORTAL))
                .andExpect(header().string("Access-Control-Expose-Headers", containsString("ETag")))
                .andExpect(header().string("Access-Control-Expose-Headers", containsString("X-Policy-Version")));
    }

    // ---- JSON Schema ----

    @Test
    void standaloneSchemaIsPublicJsonSchema2020() throws Exception {
        String body = mvc.perform(get("/api/v1/schemas/customer-policy"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith("application/schema+json"))
                .andExpect(header().string("Cache-Control", containsString("max-age=300")))
                .andReturn().getResponse().getContentAsString();
        JsonNode s = JSON.readTree(body);
        assertThat(s.get("$schema").asText()).isEqualTo("https://json-schema.org/draft/2020-12/schema");
        assertThat(s.get("title").asText()).isEqualTo("CustomerPolicy");
        assertThat(s.get("required")).extracting(JsonNode::asText).containsExactly("customerId");
        assertThat(s.at("/properties/relay/$ref").asText()).isEqualTo("#/$defs/RelayConfig");
        assertThat(s.at("/properties/rules/items/$ref").asText()).isEqualTo("#/$defs/PolicyRule");
        assertThat(s.at("/$defs/RelayConfig/required/0").asText()).isEqualTo("upstreamHost");
        assertThat(s.at("/$defs/QuarantineConfig/properties/retentionDays/maximum").asInt()).isEqualTo(3650);
        assertThat(s.at("/$defs/PolicyRule/properties/action/enum")).extracting(JsonNode::asText)
                .contains("REJECT", "QUARANTINE", "TAG_AND_FORWARD", "WEBHOOK_ALERT", "ALLOW");
        // Durations are ISO-8601 text, as the loader reads them, not Jackson's Duration object.
        assertThat(s.at("/$defs/EngineConfig/properties/timeout/type").toString()).contains("string");
        assertThat(s.at("/$defs/EngineConfig/properties/timeout/properties").isMissingNode()).isTrue();
        assertThat(body).doesNotContain("#/components/");
    }

    @Test
    void openApiDocumentCarriesTheSchemaForThePolicyEndpoints() throws Exception {
        JsonNode api = JSON.readTree(mvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertThat(api.get("openapi").asText()).startsWith("3.1");
        assertThat(api.at("/components/schemas/CustomerPolicy/properties/customerId").isMissingNode()).isFalse();
        JsonNode put = api.at("/paths/~1api~1v1~1policies~1{customerId}/put/requestBody/content");
        assertThat(put.at("/application~1yaml/schema/$ref").asText()).isEqualTo(PolicySchema.REF);
        assertThat(put.at("/application~1json/schema/$ref").asText()).isEqualTo(PolicySchema.REF);
        JsonNode validate = api.at("/paths/~1api~1v1~1policies~1{customerId}~1validate/post/requestBody/content");
        assertThat(validate.at("/application~1yaml/schema/$ref").asText()).isEqualTo(PolicySchema.REF);
    }

    // ---- structured validation errors ----

    @Test
    void invalidPoliciesGetProblemDetailsWithAPointer() throws Exception {
        String badEnum = yaml("acme").replace("action: REJECT", "action: EXPLODE");
        mvc.perform(put("/api/v1/policies/acme").with(bearer(alice)).header("If-None-Match", "*")
                        .contentType("application/yaml").content(badEnum))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.title").value("Invalid policy"))
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath("$.detail", containsString("EXPLODE")))
                .andExpect(jsonPath("$.errors", hasSize(1)))
                .andExpect(jsonPath("$.errors[0].pointer").value("/rules/0/action"))
                .andExpect(jsonPath("$.errors[0].line").value(7));

        mvc.perform(post("/api/v1/policies/acme/validate").with(bearer(alice))
                        .contentType("application/yaml").content("customerId: acme\nrules: [unclosed"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors[0].pointer").value("/rules/0"))
                .andExpect(jsonPath("$.errors[0].line").isNumber());

        mvc.perform(post("/api/v1/policies/acme/validate").with(bearer(alice))
                        .contentType("application/json").content("{\"customerId\":\"globex\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors[0].pointer").value("/customerId"));

        // A block whose own checks fail is named; the detail names the field.
        mvc.perform(post("/api/v1/policies/acme/validate").with(bearer(alice))
                        .contentType("application/json")
                        .content("{\"customerId\":\"acme\",\"quarantine\":{\"retentionDays\":9999}}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors[0].pointer").value("/quarantine"))
                .andExpect(jsonPath("$.detail", containsString("retentionDays")));

        mvc.perform(post("/api/v1/policies/acme/validate").with(bearer(alice))
                        .contentType("application/json")
                        .content("{\"customerId\":\"acme\",\"rules\":[{},{\"direction\":\"SIDEWAYS\"}]}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors[0].pointer").value("/rules/1/direction"));
    }

    // ---- preconditions for portal logins ----

    @Test
    void portalWritesNeedIfMatchOrIfNoneMatchStar() throws Exception {
        mvc.perform(put("/api/v1/policies/acme").with(bearer(alice))
                        .contentType("application/yaml").content(yaml("acme")))
                .andExpect(status().isPreconditionRequired())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));
        String v1 = mvc.perform(put("/api/v1/policies/acme").with(bearer(alice)).header("If-None-Match", "*")
                        .contentType("application/yaml").content(yaml("acme")))
                .andExpect(status().isOk())
                .andReturn().getResponse().getHeader("ETag");

        // Create-only again: a policy exists now, so 412 with the current ETag.
        mvc.perform(put("/api/v1/policies/acme").with(bearer(alice)).header("If-None-Match", "*")
                        .contentType("application/yaml").content(yaml("acme") + "# again\n"))
                .andExpect(status().isPreconditionFailed())
                .andExpect(header().string("ETag", v1))
                .andExpect(jsonPath("$.title").value("Precondition failed"));

        mvc.perform(put("/api/v1/policies/acme").with(bearer(alice)).header("If-Match", v1)
                        .contentType("application/yaml").content(yaml("acme") + "# edit\n"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Policy-Version", "2"));

        // Operator logins too; the operator key (scripts) may still write unconditionally.
        String bob = token(c -> c.subject("sub-bob").claim("username", "bob@ops.test")
                .claim("cognito:groups", List.of("operators")));
        mvc.perform(delete("/api/v1/policies/acme").with(bearer(bob)))
                .andExpect(status().isPreconditionRequired());
        mvc.perform(put("/api/v1/policies/acme").header("X-API-Key", ADMIN)
                        .contentType("application/yaml").content(yaml("acme")))
                .andExpect(status().isOk());
    }

    // ---- webhook test send ----

    @Test
    void webhookTestSendsASignedSampleAndReportsTheAnswer() throws Exception {
        putAsOperator("acme", yaml("acme") + """
                webhook:
                  url: http://127.0.0.1:%d/hook
                  secret: s3cret-value
                """.formatted(hook.getAddress().getPort()));

        mvc.perform(post("/api/v1/policies/acme/webhook/test").with(bearer(alice)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.delivered").value(true))
                .andExpect(jsonPath("$.statusCode").value(204))
                .andExpect(jsonPath("$.signed").value(true))
                .andExpect(jsonPath("$.error").doesNotExist())
                .andExpect(content().string(not(containsString("s3cret"))));

        String body = lastHook.get("body");
        JsonNode payload = JSON.readTree(body);
        assertThat(payload.get("test").asBoolean()).isTrue();
        assertThat(payload.get("customerId").asText()).isEqualTo("acme");
        assertThat(lastHook.get("signature"))
                .isEqualTo(WebhookNotifier.sign("s3cret-value", lastHook.get("timestamp"), body));

        hookStatus.set(500);
        mvc.perform(post("/api/v1/policies/acme/webhook/test").with(bearer(alice)))
                .andExpect(jsonPath("$.delivered").value(false))
                .andExpect(jsonPath("$.statusCode").value(500))
                .andExpect(jsonPath("$.error", containsString("HTTP 500")));

        hookStatus.set(302);
        mvc.perform(post("/api/v1/policies/acme/webhook/test").with(bearer(alice)))
                .andExpect(jsonPath("$.delivered").value(false))
                .andExpect(jsonPath("$.statusCode").value(302))
                .andExpect(jsonPath("$.error", containsString("redirects are not followed")));
    }

    @Test
    void webhookTestNeedsAStoredWebhookAndTheRightCaller() throws Exception {
        mvc.perform(post("/api/v1/policies/acme/webhook/test").with(bearer(alice)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.detail", containsString("No policy")));
        putAsOperator("acme", yaml("acme"));
        mvc.perform(post("/api/v1/policies/acme/webhook/test").with(bearer(alice)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.detail", containsString("webhook.url")));

        mvc.perform(post("/api/v1/policies/globex/webhook/test").with(bearer(alice)))
                .andExpect(status().isForbidden());
        String tenantKey = tenantKeys.issue("acme", "proxy").plaintextKey();
        mvc.perform(post("/api/v1/policies/acme/webhook/test").header("X-API-Key", tenantKey))
                .andExpect(status().isForbidden());
        assertThat(lastHook).isEmpty();
    }

    @Test
    void relayPqcCheckRefusesInternalHostsAndOtherTenants() throws Exception {
        mvc.perform(post("/api/v1/policies/acme/relay/pqc-check").with(bearer(alice))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"host\":\"10.0.0.5\",\"port\":25}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.postQuantum").value(false))
                .andExpect(jsonPath("$.host").value("10.0.0.5"))
                .andExpect(jsonPath("$.error", containsString("private or internal")));
        mvc.perform(post("/api/v1/policies/acme/relay/pqc-check").with(bearer(alice))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"host\":\" \"}"))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/api/v1/policies/globex/relay/pqc-check").with(bearer(alice))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"host\":\"10.0.0.5\"}"))
                .andExpect(status().isForbidden());
    }

    // ---- paging contract on management-api lists ----

    @Test
    void customerListIsPagedSortedAndSearchable() throws Exception {
        for (int i = 0; i < 4; i++) createCustomer("zeta_" + i);
        mvc.perform(get("/api/v1/customers").header("X-API-Key", ADMIN).param("size", "1000"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.page.size").value(100))
                .andExpect(jsonPath("$.page.totalElements").value(6))
                .andExpect(jsonPath("$.content[0].customerId").value("acme"));
        mvc.perform(get("/api/v1/customers").header("X-API-Key", ADMIN)
                        .param("size", "2").param("page", "1").param("sort", "customerId,desc"))
                .andExpect(jsonPath("$.content[*].customerId").value(org.hamcrest.Matchers.contains("zeta_1", "zeta_0")))
                .andExpect(jsonPath("$.page.totalPages").value(3));
        mvc.perform(get("/api/v1/customers").header("X-API-Key", ADMIN).param("q", "ZETA_"))
                .andExpect(jsonPath("$.page.totalElements").value(4));
        // _ is literal, not a LIKE wildcard.
        mvc.perform(get("/api/v1/customers").header("X-API-Key", ADMIN).param("q", "a_m"))
                .andExpect(jsonPath("$.page.totalElements").value(0));
        mvc.perform(get("/api/v1/customers").header("X-API-Key", ADMIN).param("sort", "contactEmail"))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.detail", startsWith("Cannot sort by 'contactEmail'")));
    }

    @Test
    void versionsAndSmtpUsersArePaged() throws Exception {
        for (int i = 0; i < 3; i++) putAsOperator("acme", yaml("acme") + "# v" + i + "\n");
        mvc.perform(get("/api/v1/policies/acme/versions").with(bearer(alice)).param("size", "1").param("page", "1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content", hasSize(1)))
                .andExpect(jsonPath("$.content[0].version").value(2))
                .andExpect(jsonPath("$.page.totalElements").value(3));
        mvc.perform(get("/api/v1/policies/acme/versions").with(bearer(alice)).param("sort", "version,asc"))
                .andExpect(jsonPath("$.content[0].version").value(1));
        mvc.perform(get("/api/v1/policies/acme/versions").with(bearer(alice)).param("sort", "body"))
                .andExpect(status().isBadRequest());

        for (String u : List.of("b@acme.test", "a@acme.test", "scanner@acme.test")) {
            mvc.perform(post("/api/v1/customers/acme/smtp-users").with(bearer(alice))
                            .contentType(MediaType.APPLICATION_JSON).content("{\"username\":\"" + u + "\"}"))
                    .andExpect(status().isCreated());
        }
        mvc.perform(get("/api/v1/customers/acme/smtp-users").with(bearer(alice)))
                .andExpect(jsonPath("$.content[*].username").value(
                        org.hamcrest.Matchers.contains("a@acme.test", "b@acme.test", "scanner@acme.test")))
                .andExpect(jsonPath("$.page.size").value(25));
        mvc.perform(get("/api/v1/customers/acme/smtp-users").with(bearer(alice)).param("q", "SCAN"))
                .andExpect(jsonPath("$.page.totalElements").value(1));
        mvc.perform(get("/api/v1/customers/acme/smtp-users").with(bearer(alice)).param("sort", "passwordHash"))
                .andExpect(status().isBadRequest());
        // The proxy's credential list stays a plain, complete array.
        String tenantKey = tenantKeys.issue("acme", "proxy").plaintextKey();
        mvc.perform(get("/api/v1/customers/acme/smtp-users/credentials").header("X-API-Key", tenantKey))
                .andExpect(jsonPath("$", hasSize(3)));
        // Lists stay closed to tenant keys.
        mvc.perform(get("/api/v1/customers/acme/smtp-users").header("X-API-Key", tenantKey))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/customers").header("X-API-Key", tenantKey))
                .andExpect(status().isForbidden());
    }

    // ---- helpers ----

    private void createCustomer(String id) throws Exception {
        mvc.perform(put("/api/v1/customers/{id}", id).header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"displayName\":\"T " + id + "\",\"contactEmail\":\"ops@example.com\"}"))
                .andExpect(status().isCreated());
    }

    private void putAsOperator(String id, String body) throws Exception {
        mvc.perform(put("/api/v1/policies/{id}", id).header("X-API-Key", ADMIN)
                        .contentType("application/yaml").content(body))
                .andExpect(status().isOk());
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

    private static RequestPostProcessor bearer(String token) {
        return r -> { r.addHeader("Authorization", "Bearer " + token); return r; };
    }

    private static String customer(String customerId, String username) {
        return token(c -> c.subject("sub-" + username).claim("username", username).claim("customer_id", customerId));
    }

    private static String token(java.util.function.Consumer<JwtClaimsSet.Builder> customize) {
        Instant now = Instant.now();
        JwtClaimsSet.Builder b = JwtClaimsSet.builder().issuer(ISSUER).audience(List.of(CLIENT)).subject("sub")
                .issuedAt(now).expiresAt(now.plusSeconds(600));
        customize.accept(b);
        NimbusJwtEncoder enc = new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(SIGNING)));
        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256).keyId(SIGNING.getKeyID()).build();
        return enc.encode(JwtEncoderParameters.from(header, b.build())).getTokenValue();
    }

    private static RSAKey rsa() {
        try {
            return new RSAKeyGenerator(2048).keyID("k").generate();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
