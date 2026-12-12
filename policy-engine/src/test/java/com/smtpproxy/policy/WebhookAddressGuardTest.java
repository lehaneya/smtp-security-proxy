package com.smtpproxy.policy;

import com.sun.net.httpserver.HttpServer;
import org.apache.hc.client5.http.classic.methods.HttpPost;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class WebhookAddressGuardTest {

    @Test
    void internalAddressesAreNotPublic() throws Exception {
        for (String a : new String[]{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254",
                "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "198.18.0.1", "192.0.0.8",
                "::1", "::", "fe80::1", "fd00:ec2::254", "::ffff:10.0.0.1", "::ffff:127.0.0.1", "64:ff9b::a9fe:a9fe"}) {
            assertThat(WebhookAddressGuard.isPublic(InetAddress.getByName(a))).as(a).isFalse();
        }
        for (String a : new String[]{"93.184.215.14", "8.8.8.8", "100.128.0.1", "2606:4700::1111", "::ffff:8.8.8.8"}) {
            assertThat(WebhookAddressGuard.isPublic(InetAddress.getByName(a))).as(a).isTrue();
        }
    }

    @Test
    void refusesInternalTargetsAndOddUrls() {
        WebhookAddressGuard g = new WebhookAddressGuard(false);
        assertThat(g.refusal(URI.create("http://127.0.0.1:8080/hook"))).contains("private or internal");
        assertThat(g.refusal(URI.create("http://169.254.169.254/latest/meta-data/"))).contains("private or internal");
        assertThat(g.refusal(URI.create("http://localhost/hook"))).contains("private or internal");
        assertThat(g.refusal(URI.create("http://[::1]/hook"))).contains("private or internal");
        assertThat(g.refusal(URI.create("ftp://example.com/hook"))).contains("http and https");
        assertThat(g.refusal(URI.create("https://user:pw@example.com/hook"))).contains("Credentials");
        assertThat(new WebhookAddressGuard(true).refusal(URI.create("http://127.0.0.1:8080/hook"))).isNull();
    }

    /**
     * The client checks the addresses it connects to, not only {@link WebhookAddressGuard#refusal}:
     * a request that skips the up-front check (as after a DNS answer changes) still never connects.
     */
    @Test
    void clientRefusesInternalAddressesAtConnect() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> { hits.incrementAndGet(); ex.sendResponseHeaders(204, -1); ex.close(); });
        server.start();
        try (CloseableHttpClient client = new WebhookAddressGuard(false)
                .httpClient(Duration.ofSeconds(2), Duration.ofSeconds(2), 2)) {
            String url = "http://localhost:" + server.getAddress().getPort() + "/";
            assertThatThrownBy(() -> client.execute(new HttpPost(url), r -> r.getCode()))
                    .isInstanceOf(WebhookAddressGuard.RefusedAddressException.class);
            assertThat(hits.get()).isZero();
        } finally {
            server.stop(0);
        }
        // With the check lifted (development) the same request goes through.
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> { hits.incrementAndGet(); ex.sendResponseHeaders(204, -1); ex.close(); });
        server.start();
        try (CloseableHttpClient client = new WebhookAddressGuard(true)
                .httpClient(Duration.ofSeconds(2), Duration.ofSeconds(2), 2)) {
            String url = "http://localhost:" + server.getAddress().getPort() + "/";
            int code = client.execute(new HttpPost(url), r -> r.getCode());
            assertThat(code).isEqualTo(204);
        } finally {
            server.stop(0);
        }
    }
}
