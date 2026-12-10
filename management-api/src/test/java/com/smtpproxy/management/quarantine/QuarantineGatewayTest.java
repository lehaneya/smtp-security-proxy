package com.smtpproxy.management.quarantine;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;

import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.http.HttpClient;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** {@link QuarantineGateway} when quarantine-service isn't there to answer. */
class QuarantineGatewayTest {

    private static QuarantineGateway gateway(String url, Duration timeout) {
        return new QuarantineGateway(HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build(),
                url, "k", timeout);
    }

    private static int status(ResponseStatusException e) {
        return e.getStatusCode().value();
    }

    @Test
    void notConfiguredIs503() {
        assertThatThrownBy(() -> gateway("", Duration.ofSeconds(1)).forward("GET", "api/v1/quarantine/a", null, null))
                .isInstanceOfSatisfying(ResponseStatusException.class, e -> assertThat(status(e)).isEqualTo(503));
    }

    @Test
    void unreachableIs502() throws Exception {
        int port;
        try (ServerSocket s = new ServerSocket(0)) {
            port = s.getLocalPort();
        }
        assertThatThrownBy(() -> gateway("http://127.0.0.1:" + port, Duration.ofSeconds(1))
                .forward("GET", "api/v1/quarantine/a", null, null))
                .isInstanceOfSatisfying(ResponseStatusException.class, e -> assertThat(status(e)).isEqualTo(502));
    }

    @Test
    void tooSlowIs504() throws Exception {
        HttpServer slow = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        slow.createContext("/", ex -> {
            try { Thread.sleep(2_000); } catch (InterruptedException ignored) { }
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        slow.start();
        try {
            assertThatThrownBy(() -> gateway("http://127.0.0.1:" + slow.getAddress().getPort(), Duration.ofMillis(200))
                    .forward("GET", "api/v1/quarantine/a", null, null))
                    .isInstanceOfSatisfying(ResponseStatusException.class, e -> assertThat(status(e)).isEqualTo(504));
        } finally {
            slow.stop(0);
        }
    }

    @Test
    void baseUrlWithAPathPrefixIsKept() throws Exception {
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        var seen = new java.util.concurrent.atomic.AtomicReference<String>();
        s.createContext("/", ex -> {
            seen.set(ex.getRequestURI().toString());
            ex.sendResponseHeaders(204, -1);
            ex.close();
        });
        s.start();
        try {
            var res = gateway("http://127.0.0.1:" + s.getAddress().getPort() + "/q", Duration.ofSeconds(2))
                    .forward("DELETE", "api/v1/quarantine/a/x", "a=1", null);
            assertThat(res.getStatusCode().value()).isEqualTo(204);
            assertThat(seen.get()).isEqualTo("/q/api/v1/quarantine/a/x?a=1");
        } finally {
            s.stop(0);
        }
    }
}
