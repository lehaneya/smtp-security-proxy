package com.smtpproxy.management.policy;

import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class WebhookTesterTest {

    private static WebhookTester tester(boolean allowPrivate, Clock clock) {
        return new WebhookTester(HttpClient.newHttpClient(), allowPrivate, Duration.ofSeconds(5),
                Duration.ofSeconds(1), clock);
    }

    @Test
    void internalAddressesAreNotPublic() throws Exception {
        for (String a : new String[]{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254",
                "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "198.18.0.1", "192.0.0.8",
                "::1", "::", "fe80::1", "fd00:ec2::254", "::ffff:10.0.0.1", "::ffff:127.0.0.1", "64:ff9b::a9fe:a9fe"}) {
            assertThat(WebhookTester.isPublic(InetAddress.getByName(a))).as(a).isFalse();
        }
        for (String a : new String[]{"93.184.215.14", "8.8.8.8", "100.128.0.1", "2606:4700::1111", "::ffff:8.8.8.8"}) {
            assertThat(WebhookTester.isPublic(InetAddress.getByName(a))).as(a).isTrue();
        }
    }

    @Test
    void refusesInternalTargetsAndOddUrls() {
        WebhookTester t = tester(false, Clock.systemUTC());
        assertThat(t.refusal(URI.create("http://127.0.0.1:8080/hook"))).contains("private or internal");
        assertThat(t.refusal(URI.create("http://169.254.169.254/latest/meta-data/"))).contains("private or internal");
        assertThat(t.refusal(URI.create("http://localhost/hook"))).contains("private or internal");
        assertThat(t.refusal(URI.create("http://[::1]/hook"))).contains("private or internal");
        assertThat(t.refusal(URI.create("ftp://example.com/hook"))).contains("http and https");
        assertThat(t.refusal(URI.create("https://user:pw@example.com/hook"))).contains("Credentials");
        assertThat(t.refusal(URI.create("https://no-such-host.invalid/hook"))).contains("does not resolve");

        // A refused target is reported, not sent.
        var r = t.test("acme", "http://10.0.0.5/hook", "secret");
        assertThat(r.delivered()).isFalse();
        assertThat(r.statusCode()).isNull();
        assertThat(r.signed()).isTrue();
        assertThat(r.error()).contains("private or internal");

        assertThat(tester(true, Clock.systemUTC()).refusal(URI.create("http://127.0.0.1:8080/hook"))).isNull();
    }

    @Test
    void eachTenantMayTestOncePerInterval() {
        Instant now = Instant.parse("2026-12-04T12:00:00Z");
        WebhookTester t = tester(false, Clock.fixed(now, ZoneOffset.UTC));
        t.test("acme", "ftp://refused.example", null);
        assertThatThrownBy(() -> t.test("acme", "ftp://refused.example", null))
                .isInstanceOf(WebhookTester.TooSoonException.class)
                .satisfies(e -> assertThat(((WebhookTester.TooSoonException) e).retryAfter()).isEqualTo(Duration.ofSeconds(5)));
        // Other tenants aren't held up.
        t.test("globex", "ftp://refused.example", null);
    }

    @Test
    void samplePayloadIsMarkedAsATest() {
        assertThat(WebhookTester.samplePayload("acme"))
                .startsWith("{\"test\":true,\"customerId\":\"acme\"")
                .contains("\"action\":\"WEBHOOK_ALERT\"");
    }
}
