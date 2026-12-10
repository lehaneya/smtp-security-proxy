package com.smtpproxy.management.quarantine;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.smtpproxy.management.apikey.TenantApiKeyService;
import com.smtpproxy.management.customer.CustomerRepository;
import com.smtpproxy.management.multitenancy.TenantSchemaService;
import com.smtpproxy.management.security.PortalJwtConfig;
import com.smtpproxy.management.security.PortalJwtConfig.PortalJwtDecoderHolder;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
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
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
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
 * Phase 9d: the quarantine API through management-api, against a stand-in quarantine-service
 * that records what reaches it.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class QuarantinePassThroughIntegrationTest {

    private static final String ADMIN = "admin-key";
    private static final String QUARANTINE_KEY = "q-key";
    private static final String ISSUER = "https://idp.test/pool";
    private static final String CLIENT = "portal-client";
    private static final String PORTAL = "https://portal.test";
    private static final RSAKey SIGNING = rsa();

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("smtp_proxy")
            .withUsername("smtp_proxy")
            .withPassword("smtp_proxy");

    /** What reached the stand-in quarantine-service. */
    record Received(String method, String path, String query, String apiKey, String authorization,
                    String contentType, String body) {}

    /** What the stand-in answers to {@code /api/v1/quarantine/**}. */
    record Answer(int status, String contentType, String body, Map<String, String> headers) {
        static Answer json(int status, String body) { return new Answer(status, "application/json", body, Map.of()); }
        static Answer empty(int status) { return new Answer(status, null, null, Map.of()); }
    }

    static final List<Received> received = new CopyOnWriteArrayList<>();
    static final AtomicReference<Answer> answer = new AtomicReference<>();
    static final HttpServer quarantine = startQuarantine();

    private static HttpServer startQuarantine() {
        try {
            HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            // Tenant schema lifecycle on customer create/delete: always fine.
            s.createContext("/admin/", ex -> {
                ex.sendResponseHeaders(201, -1);
                ex.close();
            });
            s.createContext("/api/v1/quarantine/", ex -> {
                var h = ex.getRequestHeaders();
                received.add(new Received(ex.getRequestMethod(), ex.getRequestURI().getRawPath(),
                        ex.getRequestURI().getRawQuery(), h.getFirst("X-API-Key"), h.getFirst("Authorization"),
                        h.getFirst("Content-Type"),
                        new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
                Answer a = answer.get();
                if (a.contentType() != null) ex.getResponseHeaders().add("Content-Type", a.contentType());
                a.headers().forEach((k, v) -> ex.getResponseHeaders().add(k, v));
                // Must not leak to the browser.
                ex.getResponseHeaders().add("X-Internal", "secret");
                byte[] body = a.body() == null ? new byte[0] : a.body().getBytes(StandardCharsets.UTF_8);
                ex.sendResponseHeaders(a.status(), body.length == 0 ? -1 : body.length);
                if (body.length > 0) ex.getResponseBody().write(body);
                ex.close();
            });
            s.start();
            return s;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @AfterAll
    static void stop() {
        quarantine.stop(0);
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("management.api.key", () -> ADMIN);
        registry.add("management.cors.allowed-origins", () -> PORTAL);
        registry.add("quarantine.admin.url", () -> "http://127.0.0.1:" + quarantine.getAddress().getPort());
        registry.add("quarantine.admin.apiKey", () -> QUARANTINE_KEY);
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

    @Autowired MockMvc mvc;
    @Autowired CustomerRepository customerRepo;
    @Autowired TenantSchemaService tenantSchemaService;
    @Autowired TenantApiKeyService tenantKeys;
    @Autowired com.smtpproxy.management.audit.AuditEventRepository auditRepo;

    private String alice;

    @BeforeEach
    void clean() throws Exception {
        for (String schema : tenantSchemaService.listExistingTenantSchemas()) {
            tenantSchemaService.dropSchema(schema.substring("tenant_".length()));
        }
        customerRepo.deleteAll();
        auditRepo.deleteAll();
        createCustomer("acme");
        createCustomer("globex");
        alice = customer("acme", "alice@acme.test");
        received.clear();
        answer.set(Answer.json(200, "{\"ok\":true}"));
    }

    @Test
    void listPassesTheQueryAndTheAnswerThroughUnchanged() throws Exception {
        String page = """
                {"content":[{"id":"%s","sender":"a@b.test","status":"HELD"}],\
                "page":{"size":50,"number":2,"totalElements":101,"totalPages":3}}""".formatted(UUID.randomUUID());
        answer.set(Answer.json(200, page));
        String query = "page=2&size=50&sort=sender,asc&sort=receivedAt,desc&status=RELEASED"
                + "&q=50%25%20off&from=2026-01-01T00:00:00Z&direction=INBOUND&rule=block_malware";

        // A URI, not a template, so MockMvc doesn't encode the % signs again.
        mvc.perform(get(java.net.URI.create("/api/v1/quarantine/acme?" + query)).with(bearer(alice)))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Type", "application/json"))
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(header().doesNotExist("X-Internal"))
                .andExpect(content().string(page));

        assertThat(received).singleElement().satisfies(r -> {
            assertThat(r.method()).isEqualTo("GET");
            assertThat(r.path()).isEqualTo("/api/v1/quarantine/acme");
            assertThat(r.query()).isEqualTo(query);
            assertThat(r.apiKey()).isEqualTo(QUARANTINE_KEY);
            assertThat(r.authorization()).isNull();   // the portal login stays here
        });
    }

    @Test
    void eachEndpointReachesTheSamePathAndMethod() throws Exception {
        UUID id = UUID.randomUUID();
        String bulk = "{\"ids\":[\"" + id + "\"]}";

        answer.set(Answer.json(200, "{\"id\":\"" + id + "\"}"));
        mvc.perform(get("/api/v1/quarantine/acme/{id}", id).with(bearer(alice)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.id").value(id.toString()));
        mvc.perform(get("/api/v1/quarantine/acme/{id}/headers", id).with(bearer(alice)))
                .andExpect(status().isOk());
        mvc.perform(post("/api/v1/quarantine/acme/{id}/release", id).with(bearer(alice)))
                .andExpect(status().isOk());
        answer.set(Answer.empty(204));
        mvc.perform(delete("/api/v1/quarantine/acme/{id}", id).with(bearer(alice)))
                .andExpect(status().isNoContent()).andExpect(content().string(""));
        answer.set(Answer.json(200, "{\"results\":[]}"));
        mvc.perform(post("/api/v1/quarantine/acme/release").with(bearer(alice))
                        .contentType(MediaType.APPLICATION_JSON).content(bulk))
                .andExpect(status().isOk()).andExpect(content().string("{\"results\":[]}"));
        // Operator key, too.
        mvc.perform(post("/api/v1/quarantine/acme/delete").header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON).content(bulk))
                .andExpect(status().isOk());

        assertThat(received).extracting(r -> r.method() + " " + r.path()).containsExactly(
                "GET /api/v1/quarantine/acme/" + id,
                "GET /api/v1/quarantine/acme/" + id + "/headers",
                "POST /api/v1/quarantine/acme/" + id + "/release",
                "DELETE /api/v1/quarantine/acme/" + id,
                "POST /api/v1/quarantine/acme/release",
                "POST /api/v1/quarantine/acme/delete");
        assertThat(received).allSatisfy(r -> assertThat(r.apiKey()).isEqualTo(QUARANTINE_KEY));
        assertThat(received.get(4).body()).isEqualTo(bulk);
        assertThat(received.get(4).contentType()).isEqualTo("application/json");
        assertThat(received.get(5).body()).isEqualTo(bulk);
    }

    @Test
    void releasesAndDeletesCarriedOutUpstreamAreAudited() throws Exception {
        UUID released = UUID.randomUUID();
        UUID refused = UUID.randomUUID();
        answer.set(Answer.json(200, "{\"id\":\"" + released + "\",\"status\":\"RELEASED\"}"));
        mvc.perform(post("/api/v1/quarantine/acme/{id}/release", released).with(bearer(alice)))
                .andExpect(status().isOk());
        answer.set(Answer.empty(409));   // not held: nothing happened, nothing recorded
        mvc.perform(post("/api/v1/quarantine/acme/{id}/release", refused).with(bearer(alice)))
                .andExpect(status().isConflict());
        answer.set(Answer.empty(204));
        mvc.perform(delete("/api/v1/quarantine/acme/{id}", refused).header("X-API-Key", ADMIN).header("X-Actor", "ops"))
                .andExpect(status().isNoContent());
        answer.set(Answer.json(200, "{\"results\":[{\"id\":\"" + released + "\",\"result\":\"DELETED\",\"status\":204},"
                + "{\"id\":\"" + refused + "\",\"result\":\"NOT_FOUND\",\"status\":404}]}"));
        mvc.perform(post("/api/v1/quarantine/acme/delete").with(bearer(alice))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"ids\":[\"" + released + "\",\"" + refused + "\"]}"))
                .andExpect(status().isOk());
        answer.set(Answer.json(200, "{\"results\":[{\"id\":\"" + refused + "\",\"result\":\"NOT_HELD\",\"status\":409}]}"));
        mvc.perform(post("/api/v1/quarantine/acme/release").with(bearer(alice))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"ids\":[\"" + refused + "\"]}"))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/customers/acme/audit").param("action", "QUARANTINE_RELEASE")
                        .param("action", "QUARANTINE_DELETE").with(bearer(alice)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.page.totalElements").value(3))
                .andExpect(jsonPath("$.content[0].action").value("QUARANTINE_DELETE"))
                .andExpect(jsonPath("$.content[0].target").doesNotExist())
                .andExpect(jsonPath("$.content[0].details.ids[0]").value(released.toString()))
                .andExpect(jsonPath("$.content[0].details.requested").value(2))
                .andExpect(jsonPath("$.content[0].details.results.NOT_FOUND").value(1))
                .andExpect(jsonPath("$.content[1].action").value("QUARANTINE_DELETE"))
                .andExpect(jsonPath("$.content[1].target").value(refused.toString()))
                .andExpect(jsonPath("$.content[1].actor").value("operator:ops"))
                .andExpect(jsonPath("$.content[2].action").value("QUARANTINE_RELEASE"))
                .andExpect(jsonPath("$.content[2].target").value(released.toString()))
                .andExpect(jsonPath("$.content[2].actor").value("user:alice@acme.test"));
    }

    @Test
    void quarantineServiceErrorsComeBackAsTheyAre() throws Exception {
        UUID id = UUID.randomUUID();
        answer.set(Answer.empty(404));
        mvc.perform(get("/api/v1/quarantine/acme/{id}", id).with(bearer(alice)))
                .andExpect(status().isNotFound());
        answer.set(Answer.empty(409));
        mvc.perform(post("/api/v1/quarantine/acme/{id}/release", id).with(bearer(alice)))
                .andExpect(status().isConflict());
        String problem = "{\"title\":\"Bad Request\",\"status\":400,\"detail\":\"Unknown sort field: storageKey\"}";
        answer.set(new Answer(400, "application/problem+json", problem, Map.of()));
        mvc.perform(get("/api/v1/quarantine/acme?sort=storageKey").with(bearer(alice)))
                .andExpect(status().isBadRequest())
                .andExpect(header().string("Content-Type", "application/problem+json"))
                .andExpect(content().string(problem));
        answer.set(new Answer(503, null, null, Map.of("Retry-After", "30")));
        mvc.perform(post("/api/v1/quarantine/acme/{id}/release", id).with(bearer(alice)))
                .andExpect(status().isServiceUnavailable())
                .andExpect(header().string("Retry-After", "30"));
    }

    @Test
    void quarantineServiceRefusingOurKeyIsABadGatewayNotTheCallersFault() throws Exception {
        for (int code : new int[] {401, 403}) {
            answer.set(Answer.empty(code));
            mvc.perform(get("/api/v1/quarantine/acme").with(bearer(alice)))
                    .andExpect(status().isBadGateway())
                    .andExpect(header().string("Content-Type", "application/problem+json"))
                    .andExpect(content().string(containsString("refused")));
        }
    }

    @Test
    void callersOutsideTheTenantAreRefusedBeforeAnythingIsForwarded() throws Exception {
        UUID id = UUID.randomUUID();
        String bulk = "{\"ids\":[\"" + id + "\"]}";
        String acmeKey = tenantKeys.issue("acme", "proxy").plaintextKey();
        String nobody = token(c -> c.subject("sub-x").claim("username", "x"));

        // alice (acme) on globex, every endpoint.
        List<MockHttpServletRequestBuilder> onGlobex = List.of(
                get("/api/v1/quarantine/globex"),
                get("/api/v1/quarantine/globex/{id}", id),
                get("/api/v1/quarantine/globex/{id}/headers", id),
                post("/api/v1/quarantine/globex/{id}/release", id),
                delete("/api/v1/quarantine/globex/{id}", id),
                post("/api/v1/quarantine/globex/release").contentType(MediaType.APPLICATION_JSON).content(bulk),
                post("/api/v1/quarantine/globex/delete").contentType(MediaType.APPLICATION_JSON).content(bulk));
        for (var req : onGlobex) {
            mvc.perform(req.with(bearer(alice))).andExpect(status().isForbidden());
        }
        // The proxy's tenant key, a login with no tenant, and no credentials, on acme.
        mvc.perform(get("/api/v1/quarantine/acme").header("X-API-Key", acmeKey)).andExpect(status().isForbidden());
        mvc.perform(delete("/api/v1/quarantine/acme/{id}", id).header("X-API-Key", acmeKey))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/quarantine/acme").with(bearer(nobody))).andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/quarantine/acme")).andExpect(status().isUnauthorized());  // logins are on
        // Ingest isn't passed through.
        mvc.perform(post("/api/v1/quarantine/acme").header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().is4xxClientError());

        assertThat(received).isEmpty();
    }

    @Test
    void badInputIsRefusedHere() throws Exception {
        mvc.perform(get("/api/v1/quarantine/acme/not-a-uuid").with(bearer(alice)))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/api/v1/quarantine/acme/..%2F..%2Fadmin/release").with(bearer(alice)))
                .andExpect(status().is4xxClientError());
        mvc.perform(get("/api/v1/quarantine/Bad-ID").header("X-API-Key", ADMIN))
                .andExpect(status().isBadRequest());
        mvc.perform(get("/api/v1/quarantine/nobody").header("X-API-Key", ADMIN))
                .andExpect(status().isNotFound());
        byte[] huge = new byte[QuarantinePassThroughController.MAX_BODY_BYTES + 1];
        java.util.Arrays.fill(huge, (byte) ' ');
        mvc.perform(post("/api/v1/quarantine/acme/release").with(bearer(alice))
                        .contentType(MediaType.APPLICATION_JSON).content(huge))
                .andExpect(status().isPayloadTooLarge());

        assertThat(received).isEmpty();
    }

    @Test
    void portalMayCallItCrossOriginAndTheSpecDescribesIt() throws Exception {
        mvc.perform(options("/api/v1/quarantine/acme/{id}", UUID.randomUUID())
                        .header("Origin", PORTAL)
                        .header("Access-Control-Request-Method", "DELETE")
                        .header("Access-Control-Request-Headers", "authorization"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", PORTAL));

        mvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.paths['/api/v1/quarantine/{customerId}'].get.responses['200']"
                        + ".content['application/json'].schema.$ref")
                        .value("#/components/schemas/QuarantineMessagePage"))
                .andExpect(jsonPath("$.paths['/api/v1/quarantine/{customerId}/release'].post.requestBody"
                        + ".content['application/json'].schema.$ref")
                        .value("#/components/schemas/QuarantineBulkRequest"))
                .andExpect(jsonPath("$.components.schemas.QuarantineHeaders.properties.truncated").exists());
    }

    // ---- helpers ----

    private void createCustomer(String id) throws Exception {
        mvc.perform(put("/api/v1/customers/{id}", id).header("X-API-Key", ADMIN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"displayName\":\"T " + id + "\",\"contactEmail\":\"ops@example.com\"}"))
                .andExpect(status().isCreated());
    }

    private static RequestPostProcessor bearer(String token) {
        return r -> { r.addHeader("Authorization", "Bearer " + token); return r; };
    }

    private static String customer(String customerId, String username) {
        return token(c -> c.subject("sub-" + username).claim("username", username).claim("customer_id", customerId));
    }

    private static String token(Consumer<JwtClaimsSet.Builder> customize) {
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
