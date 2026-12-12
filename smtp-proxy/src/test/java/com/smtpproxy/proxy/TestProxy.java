package com.smtpproxy.proxy;

import com.smtpproxy.common.relay.SmtpRelayClient;
import com.smtpproxy.common.relay.SmtpRelayConfig;
import com.smtpproxy.policy.ActionDispatcher;
import com.smtpproxy.policy.InMemoryQuarantineStore;
import com.smtpproxy.policy.PolicyEvaluator;
import com.smtpproxy.policy.PolicyHolder;
import com.smtpproxy.policy.QuarantineNotifier;
import com.smtpproxy.policy.SenderNotifier;
import com.smtpproxy.policy.WebhookNotifier;
import com.smtpproxy.scan.ScanOrchestrator;

import java.io.IOException;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/**
 * Starts a real {@link SmtpProxyServer} for a test, wired as {@code SmtpProxyApplication}
 * wires it, without TLS or AUTH. Close it in {@code @AfterAll}.
 */
final class TestProxy implements AutoCloseable {

    final SmtpProxyServer server;
    final InMemoryQuarantineStore quarantine;   // null in passthrough mode
    private final Thread thread;

    private TestProxy(SmtpProxyServer server, InMemoryQuarantineStore quarantine) {
        this.server = server;
        this.quarantine = quarantine;
        this.thread = Thread.ofVirtual().start(() -> {
            try {
                server.start();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
    }

    /** No policy source: every message is relayed (after the scan, if an orchestrator is given). */
    static TestProxy passthrough(int smtpPort, int submissionPort, int relayPort,
                                 ScanOrchestrator orchestrator) throws Exception {
        ProxyConfig config = config(smtpPort, submissionPort, relayPort);
        SmtpRelayClient relay = relayClient(config);
        TestProxy p = new TestProxy(
                new SmtpProxyServer(config, relay, orchestrator, null, null, null), null);
        p.awaitListening(smtpPort);
        return p;
    }

    /** Policy mode: the holder's policy decides; quarantined mail goes to a local store. */
    static TestProxy withPolicy(int smtpPort, int submissionPort, int relayPort,
                                ScanOrchestrator orchestrator, PolicyHolder holder) throws Exception {
        ProxyConfig config = config(smtpPort, submissionPort, relayPort);
        SmtpRelayClient relay = relayClient(config);
        InMemoryQuarantineStore store = new InMemoryQuarantineStore(config.quarantineDir());
        SmtpClientMessageRelay messageRelay = new SmtpClientMessageRelay(holder::current, config.hostname(), relay, null);
        ActionDispatcher dispatcher = new ActionDispatcher(
                messageRelay,
                store,
                // Test webhooks listen on loopback, which the address guard refuses otherwise.
                new WebhookNotifier(true),
                new QuarantineNotifier(messageRelay, config.effectiveNotificationFrom(), config.tempDir()),
                new SenderNotifier(messageRelay, config.effectiveNotificationFrom(), config.tempDir()));
        TestProxy p = new TestProxy(new SmtpProxyServer(config, relay, orchestrator, holder,
                new PolicyEvaluator(), dispatcher), store);
        p.awaitListening(smtpPort);
        return p;
    }

    private static ProxyConfig config(int smtpPort, int submissionPort, int relayPort)
            throws IOException {
        Path tmp = Files.createTempDirectory("smtp-test-proxy");
        return new ProxyConfig(
                "localhost", smtpPort, submissionPort, "localhost", relayPort, "", 0,
                26_214_400L, tmp, "qa-test",
                false, null, null, false,
                null, "", 60L, tmp.resolve("quarantine"), 0, "", "",
                Map.of(), "", "");
    }

    private static SmtpRelayClient relayClient(ProxyConfig config) {
        return new SmtpRelayClient(
                new SmtpRelayConfig(config.hostname(), config.relayHost(), config.relayPort()));
    }

    private void awaitListening(int port) throws InterruptedException {
        long deadline = System.currentTimeMillis() + 10_000;
        while (System.currentTimeMillis() < deadline) {
            try (Socket ignored = new Socket("localhost", port)) {
                return;
            } catch (IOException e) {
                Thread.sleep(50);
            }
        }
        throw new IllegalStateException("proxy did not start listening on " + port);
    }

    @Override
    public void close() {
        server.shutdown();
        thread.interrupt();
    }
}
