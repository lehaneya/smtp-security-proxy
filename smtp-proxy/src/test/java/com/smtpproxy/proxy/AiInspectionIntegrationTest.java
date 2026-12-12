package com.smtpproxy.proxy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.smtpproxy.common.engine.ScanEngine;
import com.smtpproxy.common.model.ScanResult;
import com.smtpproxy.policy.InMemoryQuarantineStore;
import com.smtpproxy.policy.PolicyHolder;
import com.smtpproxy.policy.PolicyYamlLoader;
import com.smtpproxy.scan.AiScanEngine;
import com.smtpproxy.scan.ScanOrchestrator;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Phase 10 verification (#19), end to end in one JVM: a real proxy, the real {@link AiScanEngine}
 * and its pre-checks, policy rules, quarantine, admin and sender notices, and webhooks. Only the
 * ai-gateway is a stub that answers what each test sets (its own provider, redaction and budget
 * paths are tested in the ai-gateway module), so these tests check what the proxy sends and does.
 */
class AiInspectionIntegrationTest {

    private static final int SMTP_PORT = 20725;
    private static final int SUB_PORT = 20787;
    private static final ObjectMapper JSON = new ObjectMapper();

    /** What the stub gateway does with the next request. */
    sealed interface Gateway {
        record Findings(String json) implements Gateway {}
        record Status(int code) implements Gateway {}
        record Hang() implements Gateway {}
    }

    private static final AtomicReference<Gateway> gateway = new AtomicReference<>();
    private static final List<JsonNode> inspected = new CopyOnWriteArrayList<>();
    private static final List<JsonNode> webhooks = new CopyOnWriteArrayList<>();

    private static HttpServer http;
    private static CapturingSmtpServer upstream;
    private static PolicyHolder holder;
    private static TestProxy proxy;

    @BeforeAll
    static void start() throws Exception {
        http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        http.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        http.createContext("/v1/inspect", ex -> {
            inspected.add(JSON.readTree(ex.getRequestBody().readAllBytes()));
            switch (gateway.get()) {
                case Gateway.Findings f -> {
                    byte[] b = ("{\"provider\":\"stub\",\"model\":\"stub\",\"findings\":" + f.json() + "}")
                            .getBytes(StandardCharsets.UTF_8);
                    ex.getResponseHeaders().add("Content-Type", "application/json");
                    ex.sendResponseHeaders(200, b.length);
                    ex.getResponseBody().write(b);
                }
                case Gateway.Status s -> {
                    byte[] b = "{\"error\":\"PROVIDER_ERROR\"}".getBytes(StandardCharsets.UTF_8);
                    ex.sendResponseHeaders(s.code(), b.length);
                    ex.getResponseBody().write(b);
                }
                case Gateway.Hang h -> {
                    try {
                        Thread.sleep(10_000);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
            }
            ex.close();
        });
        http.createContext("/hook", ex -> {
            webhooks.add(JSON.readTree(ex.getRequestBody().readAllBytes()));
            ex.sendResponseHeaders(204, -1);
            ex.close();
        });
        http.start();

        upstream = new CapturingSmtpServer();
        holder = new PolicyHolder(policy("OPEN"));
        ScanEngine ai = new AiScanEngine("http://127.0.0.1:" + http.getAddress().getPort(), "smpk_test",
                Duration.ofSeconds(10), Set.of("mx.acme.test"), Executors.newVirtualThreadPerTaskExecutor());
        proxy = TestProxy.withPolicy(SMTP_PORT, SUB_PORT, upstream.port(),
                new ScanOrchestrator(List.of(ai), Duration.ofSeconds(10)), holder);
    }

    @AfterAll
    static void stop() throws Exception {
        proxy.close();
        upstream.close();
        http.stop(0);
    }

    @BeforeEach
    void reset() throws Exception {
        upstream.reset();
        proxy.quarantine.clear();
        inspected.clear();
        webhooks.clear();
        holder.update(policy("OPEN"));
        gateway.set(new Gateway.Findings("[]"));
    }

    // ---- Outbound leak: quarantined, the sender gets the generic notice ----

    @Test
    void outboundApiKeyInACodeBlockIsQuarantinedAndTheSenderToldOnlyThatItIsHeld() throws Exception {
        gateway.set(new Gateway.Findings("""
                [{"category":"SOURCE_CODE_LEAK","confidence":0.95,"severity":"HIGH",
                  "reason":"Sends a live cloud access key to an external contractor"}]"""));

        String reply = send(SUB_PORT, "dev@acme.test", "contractor@outside.test", """
                From: Dev <dev@acme.test>
                To: contractor@outside.test
                Subject: prod config

                Here you go:

                ```
                AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
                AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
                ```
                """);

        assertThat(reply).startsWith("250");
        assertThat(quarantine().size()).isEqualTo(1);
        JsonNode req = inspected.getFirst();
        assertThat(req.path("direction").asText()).isEqualTo("OUTBOUND");
        assertThat(req.path("checks").toString()).contains("SOURCE_CODE_LEAK").doesNotContain("BEC_PAYMENT_FRAUD");

        // The only mail out is the sender's notice: generic, no reason, nothing from the message.
        assertThat(upstream.awaitTransactions(1, 5_000)).isTrue();
        var notice = upstream.transactions.getFirst();
        assertThat(notice.rcptTo()).containsExactly("<dev@acme.test>");
        String text = notice.contentAsLatin1();
        assertThat(text).contains("held for review by your security team").doesNotContain("Why:")
                .doesNotContain("AKIA").doesNotContain("access key");
        awaitWebhooks(1);
        assertThat(webhooks.getFirst().path("matchedRule").asText()).isEqualTo("ai-leak");
    }

    // ---- Inbound BEC ----

    @Test
    void inboundLookalikeVendorWireRequestIsQuarantinedWithTheFeaturesTheModelNeeds() throws Exception {
        gateway.set(new Gateway.Findings("""
                [{"category":"BEC_PAYMENT_FRAUD","confidence":0.94,"severity":"HIGH",
                  "reason":"Requests a wire to new bank details; sender claims to be Acme Supplies from a lookalike domain"}]"""));

        String reply = send(SMTP_PORT, "billing@acme-suppl1es.com", "ap@acme.test", """
                From: "Acme Supplies Billing" <billing@acme-suppl1es.com>
                To: ap@acme.test
                Subject: Updated remittance

                Please wire the open balance today to our new bank details: routing number 021000021.
                """);

        assertThat(reply).startsWith("250");
        assertThat(quarantine().size()).isEqualTo(1);
        JsonNode f = inspected.getFirst().path("features");
        assertThat(f.at("/lookalikeDomain/resembles").asText()).isEqualTo("acme-supplies.com");
        assertThat(f.path("paymentKeywords").toString()).contains("WIRE_TRANSFER").contains("BANK_DETAILS_CHANGE");
        awaitWebhooks(1);
        assertThat(webhooks.getFirst().path("matchedRule").asText()).isEqualTo("ai-bec-high");
        Thread.sleep(300);
        assertThat(upstream.transactions).as("inbound senders are never notified").isEmpty();
    }

    @Test
    void vipDisplayNameSpoofFromFreeMailAskingForAWireIsQuarantinedAndTheWebhookFires() throws Exception {
        gateway.set(new Gateway.Findings("""
                [{"category":"BEC_IMPERSONATION","confidence":0.93,"severity":"HIGH",
                  "reason":"Sender uses the CEO's display name from free mail and asks for an urgent wire"},
                 {"category":"BEC_PAYMENT_FRAUD","confidence":0.9,"severity":"HIGH","reason":"Urgent wire request"}]"""));

        String reply = send(SMTP_PORT, "dana.ruiz.ceo@gmail.com", "ap@acme.test", """
                From: "Dana Ruiz" <dana.ruiz.ceo@gmail.com>
                To: ap@acme.test
                Subject: quick favour

                I need a wire transfer sent today for a confidential deal. Keep this between us.
                """);

        assertThat(reply).startsWith("250");
        assertThat(quarantine().size()).isEqualTo(1);
        JsonNode f = inspected.getFirst().path("features");
        assertThat(f.at("/vipDisplayNameSpoof/vip").asText()).isEqualTo("Dana Ruiz");
        assertThat(f.path("fromFreeMail").asBoolean()).isTrue();
        awaitWebhooks(1);
        assertThat(webhooks.getFirst().path("action").asText()).isEqualTo("QUARANTINE");
        assertThat(webhooks.getFirst().toString()).contains("BEC_IMPERSONATION");
    }

    @Test
    void outboundBankDetailChangeFromAnInternalMailboxIsHeldAndTheSenderIsNotTold() throws Exception {
        gateway.set(new Gateway.Findings("""
                [{"category":"BEC_ACCOUNT_TAKEOVER","confidence":0.9,"severity":"HIGH",
                  "reason":"AR mailbox suddenly announces new bank details to a customer"}]"""));

        String reply = send(SUB_PORT, "ar@acme.test", "payables@customer.test", """
                From: "Acme AR" <ar@acme.test>
                To: payables@customer.test
                Subject: change of bank details

                Please update our bank details: new account number 99887766. Do not call to confirm.
                """);

        assertThat(reply).startsWith("250");
        assertThat(quarantine().size()).isEqualTo(1);
        awaitWebhooks(1);
        assertThat(webhooks.getFirst().path("matchedRule").asText()).isEqualTo("ai-bec-takeover");
        Thread.sleep(500);
        assertThat(upstream.transactions).as("no sender notice: the sender may be the attacker").isEmpty();
    }

    @Test
    void aRealInvoiceFromAKnownVendorPasses() throws Exception {
        gateway.set(new Gateway.Findings("[]"));

        String reply = send(SMTP_PORT, "billing@acme-supplies.com", "ap@acme.test", """
                From: "Acme Supplies Billing" <billing@acme-supplies.com>
                To: ap@acme.test
                Subject: Invoice INV-30417

                Your November invoice is in the portal; payment to the account on file as usual.
                """);

        assertThat(reply).startsWith("250");
        assertThat(upstream.awaitTransactions(1, 5_000)).isTrue();
        assertThat(upstream.transactions.getFirst().rcptTo()).containsExactly("<ap@acme.test>");
        assertThat(upstream.transactions.getFirst().contentAsLatin1()).doesNotContain("X-SmtpProxy-AI");
        assertThat(quarantine().size()).isZero();
        JsonNode f = inspected.getFirst().path("features");
        assertThat(f.path("knownVendorSender").asText()).isEqualTo("acme-supplies.com");
        assertThat(f.has("lookalikeDomain")).isFalse();
        assertThat(webhooks).isEmpty();
    }

    // ---- Gateway down ----

    @Test
    void gatewayDownFailOpenDeliversMarkedUnscanned() throws Exception {
        gateway.set(new Gateway.Status(503));

        String reply = send(SMTP_PORT, "someone@partner.test", "ap@acme.test", """
                From: Someone <someone@partner.test>
                To: ap@acme.test
                Subject: hello

                Lunch next week?
                """);

        assertThat(reply).startsWith("250");
        assertThat(upstream.awaitTransactions(1, 5_000)).isTrue();
        assertThat(upstream.transactions.getFirst().contentAsLatin1()).contains("X-SmtpProxy-AI: unscanned");
        assertThat(quarantine().size()).isZero();
    }

    @Test
    void gatewayTimeoutFailOpenAlsoDeliversMarkedUnscanned() throws Exception {
        holder.update(policy("OPEN", "PT1S"));
        gateway.set(new Gateway.Hang());

        String reply = send(SMTP_PORT, "someone@partner.test", "ap@acme.test", """
                From: Someone <someone@partner.test>
                To: ap@acme.test
                Subject: hello

                Lunch next week?
                """);

        assertThat(reply).startsWith("250");
        assertThat(upstream.awaitTransactions(1, 5_000)).isTrue();
        assertThat(upstream.transactions.getFirst().contentAsLatin1()).contains("X-SmtpProxy-AI: unscanned");
    }

    @Test
    void gatewayDownFailClosedHoldsTheMessage() throws Exception {
        holder.update(policy("CLOSED"));
        gateway.set(new Gateway.Status(503));

        String reply = send(SMTP_PORT, "someone@partner.test", "ap@acme.test", """
                From: Someone <someone@partner.test>
                To: ap@acme.test
                Subject: hello

                Lunch next week?
                """);

        assertThat(reply).startsWith("250");
        assertThat(quarantine().size()).isEqualTo(1);
        var held = quarantine().get(quarantineIds().getFirst());
        assertThat(held.scanResults()).anyMatch(r -> r instanceof ScanResult.SuspiciousContent s
                && s.engineName().equals("ai"));
        Thread.sleep(300);
        assertThat(upstream.transactions).isEmpty();
    }

    @Test
    void gatewayDownFailClosedWithoutASuspiciousContentRuleDefersSoTheSenderRetries() throws Exception {
        holder.update(policy("CLOSED", "PT5S", false));
        gateway.set(new Gateway.Status(503));

        String reply = send(SMTP_PORT, "someone@partner.test", "ap@acme.test", """
                From: Someone <someone@partner.test>
                To: ap@acme.test
                Subject: hello

                Lunch next week?
                """);

        assertThat(reply).startsWith("451 4.7.0");
        assertThat(quarantine().size()).isZero();
        Thread.sleep(300);
        assertThat(upstream.transactions).isEmpty();
    }

    @Test
    void gatewayDownFailOpenWithoutASuspiciousContentRuleStillDelivers() throws Exception {
        holder.update(policy("OPEN", "PT5S", false));
        gateway.set(new Gateway.Status(503));

        String reply = send(SMTP_PORT, "someone@partner.test", "ap@acme.test", """
                From: Someone <someone@partner.test>
                To: ap@acme.test
                Subject: hello

                Lunch next week?
                """);

        assertThat(reply).startsWith("250");
        assertThat(upstream.awaitTransactions(1, 5_000)).isTrue();
        assertThat(upstream.transactions.getFirst().contentAsLatin1()).contains("X-SmtpProxy-AI: unscanned");
    }

    // ---- helpers ----

    private static InMemoryQuarantineStore quarantine() {
        return proxy.quarantine;
    }

    private static List<String> quarantineIds() {
        return proxy.quarantine.ids();
    }

    private static String send(int port, String from, String to, String message) throws Exception {
        String data = message.replace("\n", "\r\n") + ".\r\n";
        try (RawSmtpClient c = RawSmtpClient.open(port)) {
            return c.sendMessage(from, to, data.getBytes(StandardCharsets.UTF_8));
        }
    }

    private static void awaitWebhooks(int n) throws InterruptedException {
        for (int i = 0; i < 100 && webhooks.size() < n; i++) Thread.sleep(50);
        assertThat(webhooks).hasSizeGreaterThanOrEqualTo(n);
    }

    private static com.smtpproxy.common.model.CustomerPolicy policy(String failMode) throws Exception {
        return policy(failMode, "PT5S");
    }

    /** The default AI rules from the policy reference, with this test's webhook. */
    private static com.smtpproxy.common.model.CustomerPolicy policy(String failMode, String timeout) throws Exception {
        return policy(failMode, timeout, true);
    }

    /** @param aiDownRule whether the policy has the {@code SUSPICIOUS_CONTENT → QUARANTINE} rule */
    private static com.smtpproxy.common.model.CustomerPolicy policy(String failMode, String timeout, boolean aiDownRule)
            throws Exception {
        String yaml = """
                customerId: qa-test
                version: 1
                domains:
                  inbound: [acme.test]
                scanning:
                  ai:
                    enabled: true
                    timeout: %s
                    failMode: %s
                    checks:
                      inbound: [BEC_PAYMENT_FRAUD, BEC_IMPERSONATION, BEC_DATA_REQUEST, PHISHING, SOCIAL_ENGINEERING]
                      outbound: [SOURCE_CODE_LEAK, FINANCIAL_DATA_LEAK, PROPRIETARY_LEAK, BEC_ACCOUNT_TAKEOVER]
                    bec:
                      vips:
                        - { name: "Dana Ruiz", title: "CEO", addresses: ["dana.ruiz@acme.test"] }
                      knownVendors: ["acme-supplies.com"]
                      financeContacts: ["ap@acme.test"]
                webhook:
                  url: http://127.0.0.1:%d/hook
                rules:
                  - name: ai-down
                    condition: SUSPICIOUS_CONTENT
                    action: QUARANTINE
                  - name: ai-bec-high
                    direction: INBOUND
                    condition: AI_FINDING
                    categories: [BEC_PAYMENT_FRAUD, BEC_IMPERSONATION, BEC_DATA_REQUEST]
                    minConfidence: 0.8
                    action: QUARANTINE
                    webhookAlert: true
                  - name: ai-bec-medium
                    direction: INBOUND
                    condition: AI_FINDING
                    categories: [BEC_PAYMENT_FRAUD, BEC_IMPERSONATION, BEC_DATA_REQUEST]
                    minConfidence: 0.5
                    action: TAG_AND_FORWARD
                    headerTag: "X-SmtpProxy-AI-Warning: possible BEC - verify by phone"
                  - name: ai-bec-takeover
                    direction: OUTBOUND
                    condition: AI_FINDING
                    categories: [BEC_ACCOUNT_TAKEOVER]
                    minConfidence: 0.7
                    action: QUARANTINE
                    notifySender: NONE
                    webhookAlert: true
                  - name: ai-leak
                    direction: OUTBOUND
                    condition: AI_FINDING
                    categories: [SOURCE_CODE_LEAK, FINANCIAL_DATA_LEAK, PROPRIETARY_LEAK]
                    minConfidence: 0.7
                    action: QUARANTINE
                    notifySender: GENERIC
                    webhookAlert: true
                quarantine:
                  retentionDays: 30
                """.formatted(timeout, failMode, http.getAddress().getPort());
        if (!aiDownRule) {
            yaml = yaml.replace("""
                      - name: ai-down
                        condition: SUSPICIOUS_CONTENT
                        action: QUARANTINE
                    """, "");
        }
        return PolicyYamlLoader.loadYaml(yaml);
    }
}
