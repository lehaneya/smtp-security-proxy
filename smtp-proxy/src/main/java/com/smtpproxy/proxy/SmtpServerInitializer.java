package com.smtpproxy.proxy;

import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.relay.SmtpRelayClient;
import com.smtpproxy.policy.ActionDispatcher;
import com.smtpproxy.policy.PolicyEvaluator;
import com.smtpproxy.policy.PolicyHolder;
import com.smtpproxy.proxy.metrics.ProxyMetrics;
import com.smtpproxy.scan.ScanOrchestrator;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelPipeline;
import io.netty.channel.socket.SocketChannel;
import io.netty.handler.codec.LineBasedFrameDecoder;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.timeout.IdleStateHandler;

import java.util.concurrent.TimeUnit;

/**
 * Assembles the Netty channel pipeline for each incoming SMTP connection.
 *
 * <p>Two TLS modes are supported, selected at construction time:
 * <ul>
 *   <li>{@link TlsMode#STARTTLS} (port 25): connection starts plaintext;
 *       the {@link SmtpServerSessionHandler} dynamically inserts an {@code SslHandler}
 *       on the {@code STARTTLS} command.</li>
 *   <li>{@link TlsMode#IMPLICIT} (port 587): {@code SslHandler} is placed first
 *       in the pipeline — TLS handshake happens before any SMTP dialogue.</li>
 *   <li>{@link TlsMode#NONE}: no TLS support (testing / plaintext fallback).</li>
 * </ul>
 *
 * <p>Pipeline order (implicit TLS):
 * <ol>
 *   <li>{@code SslHandler} — TLS handshake before any bytes</li>
 *   <li>{@link IdleStateHandler} — fires idle event after 300s</li>
 *   <li>{@link LineBasedFrameDecoder} — CRLF line splitting</li>
 *   <li>{@link SmtpServerSessionHandler} — SMTP state machine</li>
 * </ol>
 *
 * <p>Pipeline order (STARTTLS / none):
 * <ol>
 *   <li>{@link IdleStateHandler}</li>
 *   <li>{@link LineBasedFrameDecoder}</li>
 *   <li>{@link SmtpServerSessionHandler} — inserts SslHandler on STARTTLS command</li>
 * </ol>
 */
public class SmtpServerInitializer extends ChannelInitializer<SocketChannel> {

    /** RFC 5321 §4.5.3.2: server MUST wait at least 5 minutes. */
    private static final int IDLE_TIMEOUT_SECONDS = 300;

    /**
     * Maximum line length. RFC 5321 limits command lines to 512 bytes and DATA lines
     * to 998 bytes; we allow 4 KB to be permissive for header folding and long paths.
     */
    private static final int MAX_LINE_BYTES = 4096;

    private final ProxyConfig config;
    private final SmtpRelayClient relayClient;
    private final ScanOrchestrator scanOrchestrator;
    private final PolicyHolder policyHolder;
    private final PolicyEvaluator policyEvaluator;
    private final ActionDispatcher actionDispatcher;
    private final ProxyMetrics metrics;
    private final MailDirection direction;
    private final TlsMode tlsMode;
    private final SslContext sslContext;
    private final SmtpAuthenticator authenticator;

    /**
     * @param scanOrchestrator may be null to skip scanning
     * @param policyHolder     may be null to skip policy evaluation (passthrough mode)
     * @param sslContext       required when tlsMode is STARTTLS or IMPLICIT; may be null for NONE
     * @param authenticator    SMTP AUTH checker for this port, or {@code null} for no AUTH
     */
    public SmtpServerInitializer(ProxyConfig config, SmtpRelayClient relayClient,
                                 ScanOrchestrator scanOrchestrator,
                                 PolicyHolder policyHolder,
                                 PolicyEvaluator policyEvaluator,
                                 ActionDispatcher actionDispatcher,
                                 ProxyMetrics metrics,
                                 MailDirection direction,
                                 TlsMode tlsMode, SslContext sslContext,
                                 SmtpAuthenticator authenticator) {
        this.config = config;
        this.relayClient = relayClient;
        this.scanOrchestrator = scanOrchestrator;
        this.policyHolder = policyHolder;
        this.policyEvaluator = policyEvaluator;
        this.actionDispatcher = actionDispatcher;
        this.metrics = metrics;
        this.direction = direction;
        this.tlsMode = tlsMode;
        this.sslContext = sslContext;
        this.authenticator = authenticator;
    }

    @Override
    protected void initChannel(SocketChannel ch) {
        ChannelPipeline pipeline = ch.pipeline();

        // Implicit TLS: SslHandler goes first — TLS handshake before any SMTP bytes
        if (tlsMode == TlsMode.IMPLICIT) {
            pipeline.addLast("ssl", TlsHandlers.serverHandler(sslContext, ch.alloc()));
            TlsHandlers.sniff(pipeline);
        }

        pipeline.addLast("idle",
                new IdleStateHandler(IDLE_TIMEOUT_SECONDS, 0, 0, TimeUnit.SECONDS));

        // stripDelimiter=false: the session handler needs to know whether a line ended in CRLF
        // or a bare LF (only CRLF "." CRLF ends DATA). It strips the terminator itself.
        // failFast=true: close connection if a line exceeds MAX_LINE_BYTES.
        pipeline.addLast("line-decoder",
                new LineBasedFrameDecoder(MAX_LINE_BYTES, false, true));

        pipeline.addLast("smtp-session",
                new SmtpServerSessionHandler(config, relayClient, scanOrchestrator,
                        policyHolder, policyEvaluator, actionDispatcher, metrics,
                        direction, tlsMode, sslContext, authenticator));
    }
}
