package com.smtpproxy.policy;

import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.model.PolicyAction;
import com.smtpproxy.common.model.ScanResult;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class WebhookNotifierTest {

    private HttpServer server;
    private String url;
    private final AtomicReference<Headers> headers = new AtomicReference<>();
    private final AtomicReference<String> body = new AtomicReference<>();

    private final EmailEnvelope envelope = new EmailEnvelope("acme", MailDirection.INBOUND,
            "a@b.test", List.of("c@d.test"), "<m@x>", 10L, Instant.now());

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/hook", exchange -> {
            headers.set(exchange.getRequestHeaders());
            body.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
        });
        server.start();
        url = "http://127.0.0.1:" + server.getAddress().getPort() + "/hook";
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    @Test
    void signsPayloadWhenSecretIsSet() throws Exception {
        PolicyDecision decision = new PolicyDecision(PolicyAction.REJECT, null,
                List.of(new ScanResult.MalwareFound("clamav", "Eicar")), true, url, "top-secret", null);

        new WebhookNotifier(true).notifyAsync(url, envelope, decision).get(5, TimeUnit.SECONDS);

        String timestamp = headers.get().getFirst(WebhookNotifier.TIMESTAMP_HEADER);
        String signature = headers.get().getFirst(WebhookNotifier.SIGNATURE_HEADER);
        assertThat(Long.parseLong(timestamp))
                .isCloseTo(Instant.now().getEpochSecond(), org.assertj.core.data.Offset.offset(60L));
        assertThat(signature).isEqualTo(WebhookNotifier.sign("top-secret", timestamp, body.get()));
        assertThat(signature).matches("sha256=[0-9a-f]{64}");
        assertThat(body.get()).contains("\"customerId\":\"acme\"").contains("\"action\":\"REJECT\"");
    }

    @Test
    void unsignedWithoutSecret() throws Exception {
        PolicyDecision decision = new PolicyDecision(PolicyAction.REJECT, null,
                List.of(new ScanResult.MalwareFound("clamav", "Eicar")), true, url);

        new WebhookNotifier(true).notifyAsync(url, envelope, decision).get(5, TimeUnit.SECONDS);

        assertThat(body.get()).isNotEmpty();
        assertThat(headers.get().containsKey(WebhookNotifier.SIGNATURE_HEADER)).isFalse();
        assertThat(headers.get().containsKey(WebhookNotifier.TIMESTAMP_HEADER)).isFalse();
    }

    @Test
    void refusesInternalAddressesByDefault() throws Exception {
        PolicyDecision decision = new PolicyDecision(PolicyAction.REJECT, null,
                List.of(new ScanResult.MalwareFound("clamav", "Eicar")), true, url);

        new WebhookNotifier().notifyAsync(url, envelope, decision).get(5, TimeUnit.SECONDS);
        String byName = url.replace("127.0.0.1", "localhost");
        new WebhookNotifier().notifyAsync(byName, envelope, decision).get(5, TimeUnit.SECONDS);

        assertThat(body.get()).isNull();
    }

    @Test
    void signMatchesKnownVector() {
        // printf '%s' '1700000000.{"a":1}' | openssl dgst -sha256 -hmac key
        assertThat(WebhookNotifier.sign("key", "1700000000", "{\"a\":1}"))
                .isEqualTo("sha256=a438e398bfafc57e4396bb7fc2304422f0f768e965d073ca313cb52e22e6ad03");
    }
}
