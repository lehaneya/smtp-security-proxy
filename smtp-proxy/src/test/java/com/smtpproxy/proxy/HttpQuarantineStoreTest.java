package com.smtpproxy.proxy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.PolicyAction;
import com.smtpproxy.common.model.PolicyRule;
import com.smtpproxy.common.model.PolicyRule.RuleCondition;
import com.smtpproxy.common.model.ScanResult;
import com.smtpproxy.common.model.ScanResult.Clean;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class HttpQuarantineStoreTest {

    private HttpServer server;
    private int port;
    private final AtomicReference<Map<String, Object>> lastBody = new AtomicReference<>();
    private final AtomicReference<String> lastApiKey = new AtomicReference<>();
    private final AtomicReference<String> lastPath = new AtomicReference<>();
    private int nextStatus = 201;

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        port = server.getAddress().getPort();
        ObjectMapper mapper = new ObjectMapper();
        server.createContext("/api/v1/quarantine", exchange -> {
            lastApiKey.set(exchange.getRequestHeaders().getFirst("X-API-Key"));
            lastPath.set(exchange.getRequestURI().getPath());
            byte[] body = exchange.getRequestBody().readAllBytes();
            @SuppressWarnings("unchecked")
            Map<String, Object> parsed = mapper.readValue(body, Map.class);
            lastBody.set(parsed);

            String pathTail = exchange.getRequestURI().getPath()
                    .substring("/api/v1/quarantine/".length());
            byte[] response = mapper.writeValueAsBytes(Map.of(
                    "id", "deadbeef-0000-0000-0000-000000000000",
                    "customerId", pathTail,
                    "status", "HELD"));
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(nextStatus, response.length);
            exchange.getResponseBody().write(response);
            exchange.close();
        });
        server.start();
    }

    @AfterEach
    void stopServer() {
        server.stop(0);
    }

    @Test
    void postsMessageAndReturnsId() throws IOException {
        Path tempFile = Files.createTempFile("httpquar-", ".eml");
        Files.writeString(tempFile, "Subject: test\r\n\r\nhello", StandardCharsets.UTF_8);

        HttpQuarantineStore store = new HttpQuarantineStore(
                "http://127.0.0.1:" + port, "secret");
        EmailEnvelope envelope = new EmailEnvelope(
                "cust", com.smtpproxy.common.model.MailDirection.INBOUND,
                "a@b.c", List.of("x@y.z"), "msg-id",
                Files.size(tempFile), Instant.now());
        PolicyRule rule = new PolicyRule(
                "rule1", null, RuleCondition.MALWARE_FOUND, null, null,
                PolicyAction.QUARANTINE, null, null, null, false, null, null);

        String id = store.store(envelope, tempFile,
                List.<ScanResult>of(new Clean("clamav")),
                rule);

        Files.deleteIfExists(tempFile);

        assertThat(id).isEqualTo("deadbeef-0000-0000-0000-000000000000");
        assertThat(lastApiKey.get()).isEqualTo("secret");
        assertThat(lastPath.get()).isEqualTo("/api/v1/quarantine/cust");
        Map<String, Object> body = lastBody.get();
        assertThat(body).doesNotContainKey("customerId");
        assertThat(body).containsEntry("sender", "a@b.c");
        assertThat(body.get("recipients")).isEqualTo(List.of("x@y.z"));
        assertThat(body).containsEntry("matchedRule", "rule1");
        assertThat(body.get("rawMessageBase64")).isInstanceOf(String.class);
        assertThat((String) body.get("rawMessageBase64")).isNotEmpty();
        assertThat(body).containsEntry("retentionSeconds", null); // service default
    }

    @Test
    void sendsPolicyRetentionInSeconds() throws IOException {
        Path tempFile = Files.createTempFile("httpquar-", ".eml");
        Files.writeString(tempFile, "body", StandardCharsets.UTF_8);
        HttpQuarantineStore store = new HttpQuarantineStore("http://127.0.0.1:" + port, "secret");
        EmailEnvelope envelope = new EmailEnvelope(
                "cust", com.smtpproxy.common.model.MailDirection.INBOUND,
                "a@b.c", List.of("x@y.z"), "msg-id", 4L, Instant.now());

        store.store(envelope, tempFile, List.of(), null, java.time.Duration.ofDays(7));
        Files.deleteIfExists(tempFile);

        assertThat(lastBody.get()).containsEntry("retentionSeconds", 604_800);
    }

    @Test
    void throwsOnNon2xxResponse() throws IOException {
        nextStatus = 500;
        Path tempFile = Files.createTempFile("httpquar-", ".eml");
        Files.writeString(tempFile, "body", StandardCharsets.UTF_8);

        HttpQuarantineStore store = new HttpQuarantineStore(
                "http://127.0.0.1:" + port + "/", "secret");
        EmailEnvelope envelope = new EmailEnvelope(
                "cust", com.smtpproxy.common.model.MailDirection.INBOUND,
                "a@b.c", List.of("x@y.z"), "msg-id", 4L, Instant.now());

        assertThatThrownBy(() -> store.store(envelope, tempFile, List.of(), null))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("HTTP 500");

        Files.deleteIfExists(tempFile);
    }
}
