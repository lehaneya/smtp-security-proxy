package com.smtpproxy.quarantine.release;

import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.relay.SmtpRelayClient;
import com.smtpproxy.common.relay.SmtpRelayConfig;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ReleaseRelayResolverTest {

    private HttpServer api;
    private String baseUrl;
    private volatile int status = 200;
    private volatile String contentType = "application/yaml";
    private volatile String policy = "";
    private final AtomicReference<String> seenKey = new AtomicReference<>();
    private final AtomicReference<String> seenPath = new AtomicReference<>();

    private final SmtpRelayClient envIn = new SmtpRelayClient(new SmtpRelayConfig("q", "env-in", 25));
    private final SmtpRelayClient envOut = new SmtpRelayClient(new SmtpRelayConfig("q", "env-out", 587));

    @BeforeEach
    void start() throws IOException {
        api = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        api.createContext("/", ex -> {
            seenKey.set(ex.getRequestHeaders().getFirst("X-API-Key"));
            seenPath.set(ex.getRequestURI().getPath());
            byte[] b = policy.getBytes(StandardCharsets.UTF_8);
            if (status == 200) {
                ex.getResponseHeaders().add("Content-Type", contentType);
                ex.sendResponseHeaders(200, b.length);
                ex.getResponseBody().write(b);
            } else {
                ex.sendResponseHeaders(status, -1);
            }
            ex.close();
        });
        api.start();
        baseUrl = "http://127.0.0.1:" + api.getAddress().getPort() + "/";
    }

    @AfterEach
    void stop() {
        api.stop(0);
    }

    private ReleaseRelayResolver resolver() {
        return new ReleaseRelayResolver(new TenantPolicyClient(baseUrl, "reader-key"), "q", envIn, envOut);
    }

    @Test
    void inboundReleaseUsesTheTenantRelayWithRequiredStartTls() throws Exception {
        policy = """
                customerId: acme
                version: 3
                relay:
                  upstreamHost: mta.acme.test
                  upstreamPort: 2525
                  requireStartTls: true
                """;
        SmtpRelayClient c = resolver().resolve("acme", MailDirection.INBOUND);

        assertThat(c.config().relayHost()).isEqualTo("mta.acme.test");
        assertThat(c.config().relayPort()).isEqualTo(2525);
        assertThat(c.config().tls()).isEqualTo(SmtpRelayConfig.TlsMode.REQUIRED);
        assertThat(seenKey.get()).isEqualTo("reader-key");
        assertThat(seenPath.get()).isEqualTo("/api/v1/policies/acme");
    }

    @Test
    void outboundReleaseUsesOutboundRelayElseEnvOutbound() throws Exception {
        contentType = "application/json";
        policy = """
                {"customerId": "acme", "version": 1,
                 "relay": {"upstreamHost": "mta.acme.test"},
                 "outboundRelay": {"upstreamHost": "smarthost.test", "upstreamPort": 587, "useTls": true}}
                """;
        SmtpRelayClient c = resolver().resolve("acme", MailDirection.OUTBOUND);
        assertThat(c.config().relayHost()).isEqualTo("smarthost.test");
        assertThat(c.config().tls()).isEqualTo(SmtpRelayConfig.TlsMode.OPPORTUNISTIC);

        policy = "{\"customerId\": \"acme\", \"version\": 2, \"relay\": {\"upstreamHost\": \"mta.acme.test\"}}";
        assertThat(resolver().resolve("acme", MailDirection.OUTBOUND)).isSameAs(envOut);
    }

    @Test
    void noPolicyStoredFallsBackToEnv() throws Exception {
        status = 404;
        assertThat(resolver().resolve("acme", MailDirection.INBOUND)).isSameAs(envIn);
    }

    @Test
    void apiErrorOrBadPolicyRefusesToGuess() {
        status = 503;
        assertThatThrownBy(() -> resolver().resolve("acme", MailDirection.INBOUND))
                .isInstanceOf(IOException.class).hasMessageContaining("503");
        status = 403;
        assertThatThrownBy(() -> resolver().resolve("acme", MailDirection.INBOUND))
                .hasMessageContaining("QUARANTINE_POLICY_API_KEY");
        status = 200;
        policy = "relay: [this is not a relay block";
        assertThatThrownBy(() -> resolver().resolve("acme", MailDirection.INBOUND))
                .isInstanceOf(IOException.class);
    }

    @Test
    void withoutPolicyApiEnvRelaysAreUsed() throws Exception {
        ReleaseRelayResolver noApi = new ReleaseRelayResolver(null, "q", envIn, null);
        assertThat(noApi.resolve("acme", MailDirection.INBOUND)).isSameAs(envIn);
        assertThat(noApi.resolve("acme", MailDirection.OUTBOUND)).isSameAs(envIn);
    }
}
