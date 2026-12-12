package com.smtpproxy.proxy;

import com.smtpproxy.common.engine.ScanEngine;
import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.relay.SmtpRelayClient;
import com.smtpproxy.common.relay.SmtpRelayConfig;
import com.smtpproxy.policy.ActionDispatcher;
import com.smtpproxy.policy.InMemoryQuarantineStore;
import com.smtpproxy.policy.MessageRelay;
import com.smtpproxy.policy.QuarantineNotifier;
import com.smtpproxy.policy.SenderNotifier;
import com.smtpproxy.policy.PolicyEvaluator;
import com.smtpproxy.policy.QuarantineStore;
import com.smtpproxy.policy.PolicyHolder;
import com.smtpproxy.policy.PolicyRefreshService;
import com.smtpproxy.policy.WebhookNotifier;
import com.smtpproxy.proxy.metrics.MetricsHttpServer;
import com.smtpproxy.proxy.metrics.ProxyMetrics;
import com.smtpproxy.scan.ClamAvScanEngine;
import com.smtpproxy.scan.OpenNlpScanEngine;
import com.smtpproxy.scan.PresidioScanEngine;
import com.smtpproxy.scan.ScanOrchestrator;
import com.smtpproxy.scan.AiScanEngine;
import com.smtpproxy.scan.ScanPipelineConfig;
import com.smtpproxy.scan.TikaScanEngine;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Entry point. Reads config from environment variables, assembles the scan pipeline,
 * starts the proxy server, and registers a JVM shutdown hook for graceful drain.
 */
public class SmtpProxyApplication {

    private static final Logger log = LoggerFactory.getLogger(SmtpProxyApplication.class);

    public static void main(String[] args) throws InterruptedException, IOException {
        // Before any HTTP or TLS client exists: trust the internal CA (INTERNAL_CA_FILE).
        com.smtpproxy.common.tls.InternalTrust.installFromEnvironment();
        ProxyConfig config = ProxyConfig.fromEnvironment();
        ScanPipelineConfig scanConfig = ScanPipelineConfig.fromEnvironment();

        log.info("Starting SMTP proxy: customer={} ports={}/{} relay={}:{} tls={}",
                config.customerId(), config.smtpPort(), config.submissionPort(),
                config.relayHost(), config.relayPort(), config.tlsEnabled());

        ProxyMetrics metrics = new ProxyMetrics(config.customerId());
        boolean policyConfigured = config.policyFile() != null
                || (config.policyApiUrl() != null && !config.policyApiUrl().isBlank());
        boolean quarantineApiConfigured =
                config.quarantineApiUrl() != null && !config.quarantineApiUrl().isBlank();
        // A policy can QUARANTINE mail. Without quarantine-service, held messages would sit on
        // pod-local disk and vanish on restart, so that fallback is opt-in for local dev only.
        if (policyConfigured && !quarantineApiConfigured && !config.quarantineAllowLocal()) {
            throw new IllegalStateException("A policy is configured but SMTP_QUARANTINE_API_URL"
                    + " is not set. Point it at quarantine-service, or set"
                    + " SMTP_QUARANTINE_ALLOW_LOCAL=true to use the local-disk store (dev only).");
        }
        // Filled in below; read lazily by the health check and gauge.
        PolicyHolder policyHolder = policyConfigured ? new PolicyHolder(null) : null;
        java.util.function.BooleanSupplier policyReady =
                () -> policyHolder == null || policyHolder.current() != null;
        MetricsHttpServer metricsServer = new MetricsHttpServer(config.metricsPort(), metrics, policyReady);
        metricsServer.start();
        if (policyConfigured) metrics.registerPolicyLoadedGauge(policyReady);
        com.smtpproxy.common.relay.SmtpRelayClient.observeTls(
                (envelope, tls) -> metrics.incRelayed(envelope.direction(), tls));

        useRelayClientCertificate(com.smtpproxy.common.relay.ClientCertificate.fromSettings(
                "SMTP_RELAY_CLIENT_CERT_PATH", System.getenv("SMTP_RELAY_CLIENT_CERT_PATH"),
                "SMTP_RELAY_CLIENT_KEY_PATH", System.getenv("SMTP_RELAY_CLIENT_KEY_PATH")));

        SmtpRelayClient inboundRelayClient = new SmtpRelayClient(new SmtpRelayConfig(
                config.hostname(), config.relayHost(), config.relayPort(), config.relayTlsMode()));
        log.info("Inbound relay (env): {}:{} tls={}", config.relayHost(), config.relayPort(),
                config.relayTlsMode());

        // Explicit outbound smarthost from env, or null. Kept separate from the passthrough
        // fallback below so the policy-driven relay can tell "unset" from "same as inbound".
        SmtpRelayClient envOutboundRelayClient = null;
        if (config.outboundRelayHost() != null && !config.outboundRelayHost().isEmpty()) {
            int outPort = config.outboundRelayPort() > 0
                    ? config.outboundRelayPort() : config.relayPort();
            envOutboundRelayClient = new SmtpRelayClient(new SmtpRelayConfig(
                    config.hostname(), config.outboundRelayHost(), outPort, config.outboundRelayTlsMode()));
            log.info("Outbound relay (env): {}:{} tls={}", config.outboundRelayHost(), outPort,
                    config.outboundRelayTlsMode());
        }
        SmtpRelayClient outboundRelayClient =
                envOutboundRelayClient != null ? envOutboundRelayClient : inboundRelayClient;

        // Sender history for the BEC checks (#96): kept by the management API the policy comes from.
        com.smtpproxy.scan.ai.SenderHistory senderHistory = com.smtpproxy.scan.ai.SenderHistory
                .fromPolicyApiUrl(config.policyApiUrl(), config.policyApiKey());
        ScanOrchestrator orchestrator = buildScanOrchestrator(scanConfig, metrics, senderHistory);

        // Policy engine. With a policy source configured, the proxy never passes mail through
        // unscanned: until a valid policy loads it defers every message with 451 (senders queue
        // and retry) and reports not-ready, while the refresher keeps trying both sources.
        PolicyEvaluator policyEvaluator = null;
        ActionDispatcher actionDispatcher = null;
        PolicyRefreshService refreshService = null;

        if (policyConfigured) {
            policyEvaluator = new PolicyEvaluator();
            QuarantineStore quarantine;
            if (quarantineApiConfigured) {
                quarantine = new HttpQuarantineStore(
                        config.quarantineApiUrl(), config.quarantineApiKey());
                log.info("Quarantine backend: HTTP API {}", config.quarantineApiUrl());
            } else {
                quarantine = new InMemoryQuarantineStore(config.quarantineDir());
                log.warn("Quarantine backend: local disk {} (SMTP_QUARANTINE_ALLOW_LOCAL=true)."
                        + " Quarantined mail is lost when this pod goes away; dev only.",
                        config.quarantineDir());
            }
            // Per-message: the tenant policy's relay / outboundRelay, else env vars.
            MessageRelay messageRelay = new SmtpClientMessageRelay(policyHolder::current,
                    config.hostname(), inboundRelayClient, envOutboundRelayClient);
            // Webhook URLs come from tenant policy: internal addresses are refused (SSRF).
            boolean webhookAllowPrivate = Boolean.parseBoolean(System.getenv("SMTP_WEBHOOK_ALLOW_PRIVATE_ADDRESSES"));
            if (webhookAllowPrivate) {
                log.warn("SMTP_WEBHOOK_ALLOW_PRIVATE_ADDRESSES=true: webhooks may call internal addresses; dev only.");
            }
            actionDispatcher = new ActionDispatcher(
                    messageRelay,
                    quarantine,
                    new WebhookNotifier(webhookAllowPrivate),
                    // Emails quarantine.adminNotificationEmail through the tenant's inbound relay.
                    new QuarantineNotifier(messageRelay, config.effectiveNotificationFrom(),
                            config.tempDir()),
                    // Rules with notifySender: tells the tenant's own outbound sender, same relay.
                    new SenderNotifier(messageRelay, config.effectiveNotificationFrom(), config.tempDir()));
            refreshService = new PolicyRefreshService(
                    policyHolder, config.policyApiUrl(), config.policyApiKey(), config.policyFile(),
                    Duration.ofSeconds(config.policyRefreshSeconds()));
            metrics.registerPolicyVersionGauge(refreshService::appliedVersion);
            refreshService.refreshNow();   // initial load: API first, then file
            refreshService.start();        // keeps retrying, whether or not that worked

            CustomerPolicy initialPolicy = policyHolder.current();
            if (initialPolicy != null) {
                log.info("Policy engine active: customer={} version={} rules={} relay={} outboundRelay={}",
                        initialPolicy.customerId(), initialPolicy.version(), initialPolicy.rules().size(),
                        initialPolicy.relay() != null ? initialPolicy.relay() : "<env>",
                        initialPolicy.outboundRelay() != null ? initialPolicy.outboundRelay() : "<env>");
            } else {
                log.error("No valid policy could be loaded (file={} api={}) — deferring all mail "
                                + "with 451 and reporting not-ready until one loads; retrying every {}s",
                        config.policyFile(), config.policyApiUrl(), config.policyRefreshSeconds());
            }
        } else {
            log.warn("No policy source configured (SMTP_POLICY_FILE / SMTP_POLICY_API_URL) — " +
                    "running in passthrough mode: mail is relayed without policy enforcement");
        }

        // SMTP AUTH on submission: env credentials, plus the tenant's API-managed users when the
        // policy comes from the management API. Once API users are on, AUTH is always required.
        java.net.URI usersUrl = SmtpUserRefreshService.usersUrlFor(config.policyApiUrl());
        if (config.policyApiUrl() != null && !config.policyApiUrl().isBlank() && usersUrl == null) {
            log.warn("SMTP_POLICY_API_URL is not of the form <base>/api/v1/policies/<customerId>; "
                    + "API-managed SMTP users are disabled");
        }
        AuthThrottle.Settings throttle = AuthThrottle.Settings.fromEnvironment();
        SmtpAuthenticator authenticator = new SmtpAuthenticator(config.authCredentials(), usersUrl != null,
                new AuthThrottle(throttle));
        log.info("SMTP AUTH throttle: {} failures per address per {}s, {} per connection, {} concurrent checks",
                throttle.maxFailuresPerIp(), throttle.window().toSeconds(), throttle.maxFailuresPerSession(),
                throttle.maxConcurrentChecks());
        SmtpUserRefreshService userRefresh = null;
        if (usersUrl != null) {
            userRefresh = new SmtpUserRefreshService(authenticator, usersUrl, config.policyApiKey(),
                    Duration.ofSeconds(config.policyRefreshSeconds()));
            userRefresh.refreshNow();
            userRefresh.start();
            log.info("SMTP AUTH required on submission: users from {}{}", usersUrl,
                    config.authCredentials().isEmpty() ? "" : " and SMTP_AUTH_CREDENTIALS");
        } else if (authenticator.required()) {
            log.info("SMTP AUTH required on submission: users from SMTP_AUTH_CREDENTIALS");
        } else {
            log.warn("SMTP AUTH is off on the submission port (no SMTP_AUTH_CREDENTIALS and no "
                    + "management API): anyone who can reach it can send mail");
        }

        SmtpProxyServer server = new SmtpProxyServer(
                config, inboundRelayClient, outboundRelayClient, orchestrator,
                policyHolder, policyEvaluator, actionDispatcher, metrics, authenticator);

        PolicyRefreshService refreshRef = refreshService;
        SmtpUserRefreshService userRefreshRef = userRefresh;
        Runtime.getRuntime().addShutdownHook(Thread.ofVirtual().unstarted(() -> {
            if (refreshRef != null) refreshRef.stop();
            if (userRefreshRef != null) userRefreshRef.stop();
            metricsServer.stop();
            server.shutdown();
        }));

        server.start(); // blocks until shutdown
    }

    private static ScanOrchestrator buildScanOrchestrator(ScanPipelineConfig cfg, ProxyMetrics metrics,
                                                          com.smtpproxy.scan.ai.SenderHistory senderHistory) {
        ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
        List<ScanEngine> engines = new ArrayList<>();

        engines.add(new ClamAvScanEngine(
                cfg.clamavHost(), cfg.clamavPort(), cfg.clamavTimeoutMs(), cfg.clamavTls(), executor));
        engines.add(new PresidioScanEngine(cfg.presidioAnalyzerUrl(), executor));
        engines.add(new TikaScanEngine(executor));

        if (!cfg.openNlpModelPaths().isEmpty()) {
            engines.add(new OpenNlpScanEngine(cfg.openNlpModelPaths(), executor));
        }
        // Always registered: it runs only for tenants whose policy enables scanning.ai, and with no
        // gateway configured those tenants get their failMode rather than a silent skip.
        engines.add(new AiScanEngine(cfg.aiGatewayUrl(), cfg.aiGatewayApiKey(), cfg.engineTimeout(),
                cfg.aiTrustedAuthservIds(), executor, senderHistory));
        if (cfg.aiGatewayUrl().isBlank()) {
            log.info("AI_GATEWAY_URL not set: policies with scanning.ai enabled will get their failMode");
        }

        log.info("Scan pipeline: {} engines registered", engines.size());
        return new ScanOrchestrator(engines, cfg.engineTimeout(), metrics::recordScanDuration);
    }

    /** Sets the relay client certificate (Phase 11) and logs it; {@code null} leaves none set. */
    static void useRelayClientCertificate(com.smtpproxy.common.relay.ClientCertificate cert) {
        SmtpRelayClient.useClientCertificate(cert);
        if (cert == null) return;
        log.info("Relay client certificate: {} (expires {})", cert.subject(), cert.leaf().getNotAfter().toInstant());
        if (cert.expired(java.time.Instant.now())) {
            log.warn("Relay client certificate {} has expired; upstreams that check it will refuse mail",
                    cert.subject());
        }
    }
}
