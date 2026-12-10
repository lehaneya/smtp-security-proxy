package com.smtpproxy.proxy;

import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.relay.SmtpRelayClient;
import com.smtpproxy.policy.ActionDispatcher;
import com.smtpproxy.policy.PolicyEvaluator;
import com.smtpproxy.policy.PolicyHolder;
import com.smtpproxy.proxy.metrics.ProxyMetrics;
import com.smtpproxy.scan.ScanOrchestrator;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.channel.ChannelFuture;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.ssl.SslContext;
import io.netty.util.concurrent.DefaultThreadFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.concurrent.CountDownLatch;

/**
 * Netty-based SMTP proxy server. Binds two ports:
 * <ul>
 *   <li>SMTP (default 25 / dev 2525) — plaintext with optional STARTTLS</li>
 *   <li>Submission (default 587 / dev 2587) — implicit TLS</li>
 * </ul>
 *
 * <p>When TLS is enabled, each port gets its own {@link SmtpServerInitializer}:
 * <ul>
 *   <li>Port 25: {@link TlsMode#STARTTLS} — starts plaintext, client upgrades via STARTTLS command</li>
 *   <li>Port 587: {@link TlsMode#IMPLICIT} — SslHandler first in pipeline</li>
 * </ul>
 *
 * <p>When TLS is disabled (e.g. in tests), both ports use {@link TlsMode#NONE}.
 *
 * <p>The Netty event loops are kept as platform threads — NIO is already non-blocking
 * so virtual threads add no benefit there and can cause pinning issues inside Netty's
 * synchronized blocks. Blocking work (scanning, relay) is offloaded to virtual threads
 * in {@link SmtpServerSessionHandler}.
 */
public class SmtpProxyServer {

    private static final Logger log = LoggerFactory.getLogger(SmtpProxyServer.class);

    private final ProxyConfig config;
    private final SmtpRelayClient inboundRelayClient;
    private final SmtpRelayClient outboundRelayClient;
    private final ScanOrchestrator scanOrchestrator;
    private final PolicyHolder policyHolder;
    private final PolicyEvaluator policyEvaluator;
    private final ActionDispatcher actionDispatcher;
    private final ProxyMetrics metrics;
    private final SmtpAuthenticator authenticator;

    private EventLoopGroup bossGroup;
    private EventLoopGroup workerGroup;

    /**
     * @param scanOrchestrator may be null to skip scanning (e.g. in tests)
     * @param policyHolder     may be null for passthrough operation
     */
    public SmtpProxyServer(ProxyConfig config, SmtpRelayClient relayClient,
                           ScanOrchestrator scanOrchestrator,
                           PolicyHolder policyHolder,
                           PolicyEvaluator policyEvaluator,
                           ActionDispatcher actionDispatcher) {
        this(config, relayClient, relayClient, scanOrchestrator, policyHolder, policyEvaluator,
                actionDispatcher, null);
    }

    public SmtpProxyServer(ProxyConfig config,
                           SmtpRelayClient inboundRelayClient,
                           SmtpRelayClient outboundRelayClient,
                           ScanOrchestrator scanOrchestrator,
                           PolicyHolder policyHolder,
                           PolicyEvaluator policyEvaluator,
                           ActionDispatcher actionDispatcher,
                           ProxyMetrics metrics) {
        this(config, inboundRelayClient, outboundRelayClient, scanOrchestrator, policyHolder,
                policyEvaluator, actionDispatcher, metrics,
                SmtpAuthenticator.fromEnv(config.authCredentials()));
    }

    /**
     * @param authenticator SMTP AUTH checker for the submission port (env and/or API users)
     */
    public SmtpProxyServer(ProxyConfig config,
                           SmtpRelayClient inboundRelayClient,
                           SmtpRelayClient outboundRelayClient,
                           ScanOrchestrator scanOrchestrator,
                           PolicyHolder policyHolder,
                           PolicyEvaluator policyEvaluator,
                           ActionDispatcher actionDispatcher,
                           ProxyMetrics metrics,
                           SmtpAuthenticator authenticator) {
        this.authenticator = authenticator;
        this.config = config;
        this.inboundRelayClient = inboundRelayClient;
        this.outboundRelayClient = outboundRelayClient;
        this.scanOrchestrator = scanOrchestrator;
        this.policyHolder = policyHolder;
        this.policyEvaluator = policyEvaluator;
        this.actionDispatcher = actionDispatcher;
        this.metrics = metrics;
    }

    public void start() throws InterruptedException {
        bossGroup = new NioEventLoopGroup(1, new DefaultThreadFactory("smtp-boss"));
        workerGroup = new NioEventLoopGroup(0, new DefaultThreadFactory("smtp-worker"));

        SslContext sslContext = null;
        if (config.tlsEnabled()) {
            sslContext = TlsContextFactory.createServerContext(config);
            log.info("TLS enabled: STARTTLS on port {}, implicit TLS on port {}",
                    config.smtpPort(), config.submissionPort());
        }

        // Port 25: STARTTLS (or NONE if TLS disabled) — no AUTH, inbound mail
        TlsMode smtpTlsMode = config.tlsEnabled() ? TlsMode.STARTTLS : TlsMode.NONE;
        SmtpServerInitializer smtpInit = new SmtpServerInitializer(
                config, inboundRelayClient, scanOrchestrator,
                policyHolder, policyEvaluator, actionDispatcher, metrics,
                MailDirection.INBOUND, smtpTlsMode, sslContext, null);

        // Port 587: implicit TLS (or NONE if TLS disabled) — AUTH required, outbound mail
        TlsMode subTlsMode = config.tlsEnabled() ? TlsMode.IMPLICIT : TlsMode.NONE;
        SmtpServerInitializer subInit = new SmtpServerInitializer(
                config, outboundRelayClient, scanOrchestrator,
                policyHolder, policyEvaluator, actionDispatcher, metrics,
                MailDirection.OUTBOUND, subTlsMode, sslContext, authenticator);

        ServerBootstrap smtpBootstrap = new ServerBootstrap()
                .group(bossGroup, workerGroup)
                .channel(NioServerSocketChannel.class)
                .childHandler(smtpInit);

        ServerBootstrap subBootstrap = new ServerBootstrap()
                .group(bossGroup, workerGroup)
                .channel(NioServerSocketChannel.class)
                .childHandler(subInit);

        ChannelFuture smtpFuture = smtpBootstrap.bind(config.smtpPort()).sync();
        log.info("SMTP proxy listening on port {} ({})", config.smtpPort(), smtpTlsMode);

        ChannelFuture subFuture = subBootstrap.bind(config.submissionPort()).sync();
        log.info("SMTP submission listening on port {} ({})", config.submissionPort(), subTlsMode);

        // Wait for the server channels to close (they won't unless shutdown() is called)
        CountDownLatch latch = new CountDownLatch(2);
        smtpFuture.channel().closeFuture().addListener(f -> latch.countDown());
        subFuture.channel().closeFuture().addListener(f -> latch.countDown());
        latch.await();
    }

    public void shutdown() {
        log.info("Shutting down SMTP proxy server");
        if (workerGroup != null) workerGroup.shutdownGracefully();
        if (bossGroup != null) bossGroup.shutdownGracefully();
    }
}
