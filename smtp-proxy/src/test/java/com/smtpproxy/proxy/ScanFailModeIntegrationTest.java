package com.smtpproxy.proxy;

import com.smtpproxy.common.engine.ScanEngine;
import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.PolicyAction;
import com.smtpproxy.common.model.PolicyRule;
import com.smtpproxy.common.model.PolicyRule.RuleCondition;
import com.smtpproxy.common.model.ScanRequest;
import com.smtpproxy.common.model.ScanResult;
import com.smtpproxy.policy.PolicyHolder;
import com.smtpproxy.scan.ScanOrchestrator;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test plan SCAN-FAILMODE: what happens to a message when a scanner is down (#53).
 *
 * <p>An engine that errors or times out yields {@code EngineFailed}, which matches no rule. The
 * message is deferred with 451 so the sender retries, with or without a {@code SUSPICIOUS_CONTENT}
 * rule: it is never relayed unscanned (see docs/reference/policy.md, "When a scanner is down").
 * A REJECT or QUARANTINE from another engine's finding still applies.
 */
class ScanFailModeIntegrationTest {

    private static final int SMTP_PORT = 20525;
    private static final int SUB_PORT = 20587;

    enum Mode { OK, FAIL, HANG }

    private static final Map<String, AtomicReference<Mode>> modes = Map.of(
            "clamav", new AtomicReference<>(Mode.OK),
            "presidio", new AtomicReference<>(Mode.OK),
            "tika", new AtomicReference<>(Mode.OK));

    private static CapturingSmtpServer upstream;
    private static PolicyHolder holder;
    private static TestProxy proxy;

    @BeforeAll
    static void start() throws Exception {
        upstream = new CapturingSmtpServer();
        holder = new PolicyHolder(policy(false));
        List<ScanEngine> engines = modes.keySet().stream().map(ScanFailModeIntegrationTest::engine).toList();
        // The ceiling bounds Tika, which has no per-policy timeout.
        proxy = TestProxy.withPolicy(SMTP_PORT, SUB_PORT, upstream.port(),
                new ScanOrchestrator(engines, Duration.ofSeconds(2)), holder);
    }

    @AfterAll
    static void stop() throws Exception {
        proxy.close();
        upstream.close();
    }

    @BeforeEach
    void reset() {
        upstream.reset();
        modes.values().forEach(m -> m.set(Mode.OK));
    }

    static Stream<Arguments> outages() {
        return Stream.of("clamav", "presidio", "tika")
                .flatMap(e -> Stream.of(Arguments.of(e, Mode.FAIL), Arguments.of(e, Mode.HANG)));
    }

    @ParameterizedTest(name = "{0} {1}, SUSPICIOUS_CONTENT rule → deferred")
    @MethodSource("outages")
    void withASuspiciousContentRuleAnOutageIsDeferred(String engine, Mode mode) throws Exception {
        holder.update(policy(true));
        modes.get(engine).set(mode);

        String reply = send();

        assertThat(reply).startsWith("451 4.7.0");
        Thread.sleep(200);
        assertThat(upstream.transactions).as("relayed despite %s %s", engine, mode).isEmpty();
    }

    @ParameterizedTest(name = "{0} {1}, no SUSPICIOUS_CONTENT rule → deferred (fail-closed)")
    @MethodSource("outages")
    void withoutASuspiciousContentRuleAnOutageIsDeferred(String engine, Mode mode) throws Exception {
        holder.update(policy(false));
        modes.get(engine).set(mode);

        String reply = send();

        assertThat(reply).startsWith("451 4.7.0");
        Thread.sleep(200);
        assertThat(upstream.transactions).as("relayed despite %s %s", engine, mode).isEmpty();
    }

    @org.junit.jupiter.api.Test
    void allEnginesUpIsRelayed() throws Exception {
        holder.update(policy(false));

        assertThat(send()).startsWith("250");
        assertThat(upstream.awaitTransactions(1, 5_000)).isTrue();
    }

    private static String send() throws Exception {
        try (RawSmtpClient c = RawSmtpClient.open(SMTP_PORT)) {
            return c.sendMessage("a@internet.test", "b@acme.test",
                    "Subject: outage\r\n\r\nbody\r\n.\r\n".getBytes(StandardCharsets.US_ASCII));
        }
    }

    private static ScanEngine engine(String name) {
        return new ScanEngine() {
            @Override public String engineName() { return name; }
            @Override public CompletableFuture<ScanResult> scan(ScanRequest request) {
                return switch (modes.get(name).get()) {
                    case OK -> CompletableFuture.completedFuture(new ScanResult.Clean(name));
                    case FAIL -> CompletableFuture.failedFuture(new java.io.IOException(name + " unreachable"));
                    case HANG -> new CompletableFuture<>();      // never completes
                };
            }
        };
    }

    private static CustomerPolicy policy(boolean suspiciousRule) {
        Duration t = Duration.ofSeconds(1);
        List<PolicyRule> rules = suspiciousRule
                ? List.of(new PolicyRule("scanner-down", null, RuleCondition.SUSPICIOUS_CONTENT,
                        null, null, PolicyAction.REJECT, 554, "5.7.1 Could not scan message",
                        null, false, null, null))
                : List.of();
        return new CustomerPolicy("qa-test", 1, Instant.now(),
                new CustomerPolicy.ScanningConfig(
                        new CustomerPolicy.EngineConfig(true, t),
                        new CustomerPolicy.PresidioConfig(true, List.of(), 0.5, t),
                        new CustomerPolicy.EngineConfig(false, t),
                        new CustomerPolicy.TikaConfig(true, 10_000_000L, List.of())),
                rules, null, null, new CustomerPolicy.QuarantineConfig(30, null), null, null, null);
    }
}
