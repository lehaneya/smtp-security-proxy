package com.smtpproxy.proxy;

import com.smtpproxy.common.exception.SmtpEnvelopeViolationException;
import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.model.PolicyAction;
import com.smtpproxy.common.model.ScanRequest;
import com.smtpproxy.common.model.ScanResult;
import com.smtpproxy.common.relay.SmtpRelayClient;
import com.smtpproxy.policy.ActionDispatcher;
import com.smtpproxy.policy.ActionOutcome;
import com.smtpproxy.policy.PolicyDecision;
import com.smtpproxy.policy.PolicyEvaluator;
import com.smtpproxy.policy.PolicyHolder;
import com.smtpproxy.proxy.metrics.ProxyMetrics;
import com.smtpproxy.scan.ScanOrchestrator;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslHandler;
import com.smtpproxy.common.tls.TlsInfo;
import io.netty.handler.timeout.IdleStateEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.HexFormat;
import java.util.Base64;
import java.util.List;

/**
 * Core SMTP server-side state machine. Receives one CRLF-stripped line per
 * {@code channelRead0} call (from {@link io.netty.handler.codec.LineBasedFrameDecoder}).
 *
 * <p>In command mode lines are decoded as UTF-8 SMTP commands. In DATA mode lines are
 * written verbatim (re-appending CRLF) to a temp file with dot-unstuffing applied. The
 * special line {@code "."} signals end-of-data per RFC 5321 §4.5.2.
 *
 * <p>Envelope parameters are validated against CVE-2025-59419 patterns in
 * {@link SmtpEnvelopeValidator} before any state is updated.
 *
 * <p><strong>STARTTLS</strong> (RFC 3207): when the TLS mode is {@link TlsMode#STARTTLS},
 * the handler advertises {@code STARTTLS} in the EHLO response. On receiving the
 * {@code STARTTLS} command, it responds with {@code 220 Ready to start TLS}, dynamically
 * inserts an {@link SslHandler} before the line decoder, and resets the session state to
 * {@link SmtpSessionState#CONNECTED} — forcing the client to re-issue EHLO after the
 * TLS handshake completes (RFC 3207 §4.2).
 *
 * <p>For implicit TLS ({@link TlsMode#IMPLICIT}), the {@code SslHandler} is already in the
 * pipeline when the connection opens; STARTTLS is neither advertised nor accepted.
 *
 * <p>Thread safety: one instance per channel; only touched by the channel's event loop thread.
 */
public class SmtpServerSessionHandler extends SimpleChannelInboundHandler<ByteBuf> {

    private static final Logger log = LoggerFactory.getLogger(SmtpServerSessionHandler.class);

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
    private final SmtpAuthenticator authenticator;   // null: no AUTH on this port
    private final SmtpSession session = new SmtpSession();

    /**
     * @param scanOrchestrator may be null to skip scanning (e.g. in tests without scan infra)
     * @param policyHolder     may be null — when null, the handler skips policy evaluation
     *                         and unconditionally relays (Phase 1/2 passthrough behavior).
     * @param authenticator    checks SMTP AUTH credentials; when it says AUTH is
     *                         {@linkplain SmtpAuthenticator#required() required}, AUTH PLAIN LOGIN is
     *                         advertised and MAIL FROM is refused until the client has authenticated.
     *                         {@code null} disables AUTH (port 25).
     */
    public SmtpServerSessionHandler(ProxyConfig config, SmtpRelayClient relayClient,
                                    ScanOrchestrator scanOrchestrator,
                                    PolicyHolder policyHolder,
                                    PolicyEvaluator policyEvaluator,
                                    ActionDispatcher actionDispatcher,
                                    ProxyMetrics metrics,
                                    MailDirection direction,
                                    TlsMode tlsMode, SslContext sslContext,
                                    SmtpAuthenticator authenticator) {
        super(true); // auto-release ByteBuf after channelRead0 (we copy what we need)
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

    private boolean authRequired() {
        return authenticator != null && authenticator.required();
    }

    /** The active tenant policy, or {@code null} (passthrough, or not loaded yet). */
    private CustomerPolicy currentPolicy() {
        return policyHolder != null ? policyHolder.current() : null;
    }

    /** Max message bytes: the policy's {@code limits.maxMessageBytes}, capped by {@code SMTP_MAX_MESSAGE_BYTES}. */
    private long maxMessageBytes() {
        CustomerPolicy p = currentPolicy();
        return p != null && p.limits() != null
                ? p.limits().effectiveMaxMessageBytes(config.maxMessageBytes())
                : config.maxMessageBytes();
    }

    // -------------------------------------------------------------------------
    // Lifecycle
    // -------------------------------------------------------------------------

    @Override
    public void channelActive(ChannelHandlerContext ctx) {
        log.debug("Connection from {}", ctx.channel().remoteAddress());
        // For implicit TLS, mark TLS as active immediately
        if (tlsMode == TlsMode.IMPLICIT) {
            session.tlsActive(true);
            SslHandler ssl = ctx.pipeline().get(SslHandler.class);
            if (ssl != null) {
                ssl.handshakeFuture().addListener(f -> {
                    if (f.isSuccess()) recordTls(ctx, ssl);
                });
            }
        }
        writeResponse(ctx, 220, config.hostname() + " ESMTP smtp-proxy");
    }

    @Override
    public void channelInactive(ChannelHandlerContext ctx) {
        cleanupDataFile();
    }

    @Override
    public void userEventTriggered(ChannelHandlerContext ctx, Object evt) {
        if (evt instanceof IdleStateEvent) {
            log.debug("Idle timeout, closing {}", ctx.channel().remoteAddress());
            writeResponse(ctx, 421, "Timeout — closing connection");
            ctx.close();
        }
    }

    @Override
    public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
        log.warn("Unexpected exception on {}: {}", ctx.channel().remoteAddress(), cause.getMessage());
        writeResponse(ctx, 451, "Local error — try again later");
        ctx.close();
        cleanupDataFile();
    }

    // -------------------------------------------------------------------------
    // Message dispatch — one line per call
    // -------------------------------------------------------------------------

    @Override
    protected void channelRead0(ChannelHandlerContext ctx, ByteBuf lineBuf) {
        // The decoder keeps the terminator: "\r\n", or a bare "\n" from a lenient client.
        int frameLen = lineBuf.readableBytes();
        boolean crlf = frameLen >= 2
                && lineBuf.getByte(lineBuf.readerIndex() + frameLen - 2) == '\r';
        int contentLen = Math.max(0, frameLen - (crlf ? 2 : 1));

        if (session.state() == SmtpSessionState.DATA_RECEIVING) {
            // DATA stays bytes: 8BITMIME content need not be valid UTF-8.
            handleDataLine(ctx, lineBuf, contentLen, crlf);
            return;
        }

        String line = lineBuf.toString(lineBuf.readerIndex(), contentLen, StandardCharsets.UTF_8);
        if (session.authInProgress()) {
            // RFC 4954: AUTH must be the last command in a pipelined group, so nothing should
            // arrive before the reply. Refuse it rather than act on it out of order.
            writeResponse(ctx, 503, "5.5.1 Authentication in progress");
        } else if (session.pendingAuthMechanism() != null) {
            // Mid-AUTH-sequence: the next line is a client continuation, not a command
            handleAuthContinuation(ctx, line);
        } else {
            handleCommandLine(ctx, line);
        }
    }

    // -------------------------------------------------------------------------
    // Command mode
    // -------------------------------------------------------------------------

    private void handleCommandLine(ChannelHandlerContext ctx, String line) {
        if (line.isBlank()) return;

        // Split into verb and optional parameter (e.g. "MAIL FROM:<user@example.com>")
        int spaceIdx = line.indexOf(' ');
        String verb = (spaceIdx > 0 ? line.substring(0, spaceIdx) : line).toUpperCase();
        String param = (spaceIdx > 0 ? line.substring(spaceIdx + 1).trim() : "");

        switch (verb) {
            case "EHLO", "HELO" -> handleEhlo(ctx, param, verb.equals("EHLO"));
            case "AUTH"         -> handleAuth(ctx, param);
            case "MAIL"         -> handleMailFrom(ctx, param);
            case "RCPT"         -> handleRcptTo(ctx, param);
            case "DATA"         -> handleData(ctx);
            case "RSET"         -> handleRset(ctx);
            case "NOOP"         -> writeResponse(ctx, 250, "OK");
            case "QUIT"         -> handleQuit(ctx);
            case "VRFY"         -> writeResponse(ctx, 252, "Cannot verify but will attempt delivery");
            case "STARTTLS"     -> handleStartTls(ctx);
            default             -> writeResponse(ctx, 502, "Command not implemented");
        }
    }

    private void handleEhlo(ChannelHandlerContext ctx, String clientHost, boolean extended) {
        log.debug("EHLO from {}", clientHost.isBlank() ? "unknown" : clientHost);
        session.state(SmtpSessionState.EHLO_RECEIVED);
        session.resetEnvelope();
        session.greeting(clientHost, extended);

        // Advertise STARTTLS only when: mode is STARTTLS and TLS is not yet active
        boolean advertiseStartTls = (tlsMode == TlsMode.STARTTLS && !session.tlsActive());

        // Build capability list dynamically
        java.util.List<String> caps = new java.util.ArrayList<>();
        caps.add(config.hostname() + " Hello " + (clientHost.isBlank() ? "client" : clientHost));
        caps.add("8BITMIME");
        caps.add("SIZE " + maxMessageBytes());
        caps.add("PIPELINING");
        if (advertiseStartTls) caps.add("STARTTLS");
        if (authRequired())    caps.add("AUTH PLAIN LOGIN");

        writeMultilineResponse(ctx, 250, caps.toArray(String[]::new));
    }

    private void handleStartTls(ChannelHandlerContext ctx) {
        if (tlsMode == TlsMode.NONE) {
            writeResponse(ctx, 502, "Command not implemented");
            return;
        }
        if (session.tlsActive()) {
            writeResponse(ctx, 503, "TLS already active");
            return;
        }
        if (tlsMode == TlsMode.IMPLICIT) {
            // Implicit TLS — STARTTLS should never be issued
            writeResponse(ctx, 503, "TLS already active");
            return;
        }

        // RFC 3207 §4: respond 220, then start TLS handshake
        writeResponse(ctx, 220, "Ready to start TLS");

        // Insert SslHandler before the line decoder so it processes raw bytes first
        SslHandler sslHandler = TlsHandlers.serverHandler(sslContext, ctx.alloc());
        ctx.pipeline().addFirst("ssl", sslHandler);
        TlsHandlers.sniff(ctx.pipeline());

        // After TLS handshake completes, reset session state to force re-EHLO (RFC 3207 §4.2)
        sslHandler.handshakeFuture().addListener(future -> {
            if (future.isSuccess()) {
                session.tlsActive(true);
                recordTls(ctx, sslHandler);
                // Reset to CONNECTED — client MUST re-issue EHLO
                session.state(SmtpSessionState.CONNECTED);
                session.resetEnvelope();
            } else {
                log.warn("TLS handshake failed for {}: {}",
                        ctx.channel().remoteAddress(), future.cause().getMessage());
                ctx.close();
            }
        });
    }

    /** Records and logs what the inbound handshake negotiated (Phase 12c). */
    private void recordTls(ChannelHandlerContext ctx, SslHandler ssl) {
        TlsInfo info = TlsInfo.of(ssl.engine().getSession(), ServerHelloSniffer.resultOf(ctx.channel()));
        session.tlsInfo(info);
        log.info("[{}] TLS {} from {} {} kex={}", config.customerId(), direction.name().toLowerCase(),
                ctx.channel().remoteAddress(), info, info.kexClass().label());
    }

    // -------------------------------------------------------------------------
    // AUTH (RFC 4954)
    // -------------------------------------------------------------------------

    /**
     * Handles the initial AUTH command. Supports AUTH PLAIN (one-step and two-step)
     * and AUTH LOGIN (multi-step challenge/response).
     */
    private void handleAuth(ChannelHandlerContext ctx, String param) {
        if (session.state() != SmtpSessionState.EHLO_RECEIVED) {
            writeResponse(ctx, 503, "Bad sequence of commands");
            return;
        }
        if (!authRequired()) {
            writeResponse(ctx, 503, "AUTH not configured");
            return;
        }
        if (session.authenticated()) {
            writeResponse(ctx, 503, "Already authenticated");
            return;
        }

        // Split "PLAIN <base64>" or "LOGIN" etc.
        int spaceIdx = param.indexOf(' ');
        String mechanism = (spaceIdx > 0 ? param.substring(0, spaceIdx) : param).toUpperCase();
        String initialResponse = (spaceIdx > 0 ? param.substring(spaceIdx + 1).trim() : "");

        switch (mechanism) {
            case "PLAIN" -> {
                if (!initialResponse.isEmpty() && !initialResponse.equals("=")) {
                    // One-step PLAIN with initial-response inline
                    authenticatePlain(ctx, initialResponse);
                } else {
                    // Two-step: send empty 334 challenge, wait for credentials
                    session.pendingAuthMechanism("PLAIN");
                    writeResponse(ctx, 334, "");
                }
            }
            case "LOGIN" -> {
                // Step 1 of 2: challenge for username
                session.pendingAuthMechanism("LOGIN");
                writeResponse(ctx, 334, base64Encode("Username:"));
            }
            default -> writeResponse(ctx, 504, "5.5.4 Unrecognized authentication mechanism");
        }
    }

    /**
     * Handles client continuation lines during a multi-step AUTH exchange.
     * Called when {@code session.pendingAuthMechanism()} is non-null.
     */
    private void handleAuthContinuation(ChannelHandlerContext ctx, String line) {
        String mechanism = session.pendingAuthMechanism();
        switch (mechanism) {
            case "PLAIN" -> {
                session.pendingAuthMechanism(null);
                authenticatePlain(ctx, line.trim());
            }
            case "LOGIN" -> {
                if (session.pendingAuthUsername() == null) {
                    // Step 2 of 3: received username, challenge for password
                    try {
                        String username = new String(Base64.getDecoder().decode(line.trim()),
                                StandardCharsets.UTF_8);
                        session.pendingAuthUsername(username);
                        writeResponse(ctx, 334, base64Encode("Password:"));
                    } catch (IllegalArgumentException e) {
                        session.pendingAuthMechanism(null);
                        writeResponse(ctx, 501, "5.5.2 Invalid base64 encoding");
                    }
                } else {
                    // Step 3 of 3: received password
                    String username = session.pendingAuthUsername();
                    session.pendingAuthMechanism(null);
                    session.pendingAuthUsername(null);
                    try {
                        String password = new String(Base64.getDecoder().decode(line.trim()),
                                StandardCharsets.UTF_8);
                        completeAuth(ctx, username, password);
                    } catch (IllegalArgumentException e) {
                        writeResponse(ctx, 501, "5.5.2 Invalid base64 encoding");
                    }
                }
            }
            default -> {
                session.pendingAuthMechanism(null);
                writeResponse(ctx, 501, "Internal auth state error");
            }
        }
    }

    /**
     * Decodes an AUTH PLAIN credential string (base64 of "\0user\0password" or "authzid\0user\0password")
     * and validates it.
     */
    private void authenticatePlain(ChannelHandlerContext ctx, String base64) {
        try {
            byte[] decoded = Base64.getDecoder().decode(base64);
            // Locate the two NUL separators
            int first = -1, second = -1;
            for (int i = 0; i < decoded.length; i++) {
                if (decoded[i] == 0) {
                    if (first < 0) first = i;
                    else { second = i; break; }
                }
            }
            if (first < 0 || second < 0) {
                writeResponse(ctx, 501, "5.5.2 Invalid PLAIN auth format");
                return;
            }
            // authzid = decoded[0..first-1] (ignored), authcid = decoded[first+1..second-1]
            String username = new String(decoded, first + 1, second - first - 1, StandardCharsets.UTF_8);
            String password = new String(decoded, second + 1, decoded.length - second - 1, StandardCharsets.UTF_8);
            completeAuth(ctx, username, password);
        } catch (IllegalArgumentException e) {
            writeResponse(ctx, 501, "5.5.2 Invalid base64 encoding");
        }
    }

    /**
     * Checks the credentials on a virtual thread (bcrypt is deliberately slow and must not
     * stall the event loop) and replies back on the channel's event loop.
     */
    private void completeAuth(ChannelHandlerContext ctx, String username, String password) {
        AuthThrottle throttle = authenticator.throttle();
        InetAddress client = clientAddress(ctx);
        Duration locked = throttle.lockedFor(client);
        if (locked != null) {
            // Locked out: answer without running bcrypt, and drop the connection.
            log.info("AUTH refused for {}: locked out for another {}s", AuthThrottle.key(client),
                    Math.max(1, locked.toSeconds()));
            if (metrics != null) metrics.incAuth("locked");
            writeResponseAndClose(ctx, 421, "4.7.0 Too many failed authentication attempts, try again later");
            return;
        }
        session.authInProgress(true);
        Thread.ofVirtual().name("smtp-auth").start(() -> {
            SmtpAuthenticator.Result result;
            try {
                if (throttle.tryAcquireCheck(AUTH_CHECK_WAIT)) {
                    try {
                        result = authenticator.verify(username, password);
                    } finally {
                        throttle.releaseCheck();
                    }
                } else {
                    result = SmtpAuthenticator.Result.BUSY;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                result = SmtpAuthenticator.Result.BUSY;
            } catch (RuntimeException e) {
                log.error("AUTH check failed for user '{}': {}", username, e.getMessage());
                result = SmtpAuthenticator.Result.UNAVAILABLE;
            }
            SmtpAuthenticator.Result r = result;
            ctx.executor().execute(() -> {
                session.authInProgress(false);
                if (metrics != null) metrics.incAuth(r.name().toLowerCase());
                switch (r) {
                    case OK -> {
                        session.authenticated(true);
                        log.debug("AUTH successful for user '{}'", username);
                        writeResponse(ctx, 235, "2.7.0 Authentication successful");
                    }
                    case INVALID -> {
                        log.warn("AUTH failed for user '{}' from {}", username, AuthThrottle.key(client));
                        throttle.recordFailure(client);
                        if (throttle.sessionExhausted(session.incAuthFailures())
                                || throttle.lockedFor(client) != null) {
                            writeResponseAndClose(ctx, 421,
                                    "4.7.0 Too many failed authentication attempts, closing connection");
                        } else {
                            writeResponse(ctx, 535, "5.7.8 Authentication credentials invalid");
                        }
                    }
                    case UNAVAILABLE -> {
                        log.warn("AUTH for user '{}' deferred: SMTP users not loaded yet", username);
                        writeResponse(ctx, 454, "4.7.0 Temporary authentication failure");
                    }
                    case BUSY -> {
                        log.warn("AUTH for user '{}' deferred: too many password checks running", username);
                        writeResponse(ctx, 454, "4.7.0 Temporary authentication failure");
                    }
                }
            });
        });
    }

    /** How long an AUTH attempt waits for a free password-check slot before answering 454. */
    private static final Duration AUTH_CHECK_WAIT = Duration.ofSeconds(5);

    /** 16 hex digits: the id in our Received header, to find a message in the logs. */
    private static String newMessageId() {
        return HexFormat.of().formatHex(java.nio.ByteBuffer.allocate(8)
                .putLong(java.util.concurrent.ThreadLocalRandom.current().nextLong()).array());
    }

    private static InetAddress clientAddress(ChannelHandlerContext ctx) {
        return ctx.channel().remoteAddress() instanceof InetSocketAddress isa ? isa.getAddress() : null;
    }

    private static String base64Encode(String s) {
        return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static final String DEFERRED_MESSAGE = "4.3.0 Policy unavailable, try again later";

    /** True when a policy source is configured but no valid policy has loaded yet. */
    private boolean policyUnavailable() {
        return policyHolder != null && policyHolder.current() == null;
    }

    private void handleMailFrom(ChannelHandlerContext ctx, String param) {
        if (session.state() != SmtpSessionState.EHLO_RECEIVED) {
            writeResponse(ctx, 503, "Bad sequence of commands");
            return;
        }
        if (authRequired() && !session.authenticated()) {
            writeResponse(ctx, 530, "5.7.0 Authentication required");
            return;
        }
        if (policyUnavailable()) {
            // Temporary failure before DATA: the sender queues the message and retries.
            if (metrics != null) metrics.incDeferred(direction);
            log.warn("[{}] Deferring MAIL FROM: no valid policy loaded", config.customerId());
            writeResponse(ctx, 451, DEFERRED_MESSAGE);
            return;
        }
        if (direction == MailDirection.INBOUND && !session.tlsActive()) {
            CustomerPolicy policy = currentPolicy();
            if (policy != null && policy.requiresInboundTls()) {
                // Fail closed even when this listener can't offer STARTTLS: the tenant asked
                // for TLS, so plain-text mail must not get through.
                log.info("[{}] Refusing plain-text MAIL FROM: policy tls.requireInbound", config.customerId());
                writeResponse(ctx, 530, "5.7.0 Must issue a STARTTLS command first");
                return;
            }
        }

        // param is "FROM:<address>" — strip "FROM:" prefix
        String addressPart = param;
        if (addressPart.toUpperCase().startsWith("FROM:")) {
            addressPart = addressPart.substring(5).trim();
        }

        String address = SmtpEnvelopeValidator.extractAddress(addressPart);
        try {
            SmtpEnvelopeValidator.validateParameters(addressPart);
            // "<>" is the null reverse-path (RFC 5321 §4.5.5): bounces and other notifications.
            if (!(address.isEmpty() && addressPart.startsWith("<>"))) {
                SmtpEnvelopeValidator.validateAddress(address);
            }
        } catch (SmtpEnvelopeViolationException e) {
            log.warn("MAIL FROM envelope violation: {}", e.getMessage());
            writeResponse(ctx, 501, "Syntax error in parameters");
            ctx.close();
            return;
        }

        // RFC 1870: refuse up front when the client declares a size over the limit.
        long declared = declaredSize(addressPart);
        if (declared > maxMessageBytes()) {
            writeResponse(ctx, 552, "5.3.4 Message size exceeds fixed maximum message size");
            return;
        }

        CustomerPolicy policy = currentPolicy();
        if (direction == MailDirection.OUTBOUND && policy != null && policy.domains() != null
                && !policy.domains().allowsSender(address)) {
            log.warn("[{}] MAIL FROM {} refused: sender domain not in domains.outbound",
                    config.customerId(), address);
            writeResponse(ctx, 550, "5.7.1 Sender domain not allowed");
            return;
        }

        session.sender(address);
        session.state(SmtpSessionState.MAIL_FROM_RECEIVED);
        writeResponse(ctx, 250, "OK");
    }

    private void handleRcptTo(ChannelHandlerContext ctx, String param) {
        SmtpSessionState s = session.state();
        if (s != SmtpSessionState.MAIL_FROM_RECEIVED && s != SmtpSessionState.RCPT_TO_RECEIVED) {
            writeResponse(ctx, 503, "Bad sequence of commands");
            return;
        }

        String addressPart = param;
        if (addressPart.toUpperCase().startsWith("TO:")) {
            addressPart = addressPart.substring(3).trim();
        }

        String address = SmtpEnvelopeValidator.extractAddress(addressPart);
        try {
            SmtpEnvelopeValidator.validateParameters(addressPart);
            SmtpEnvelopeValidator.validateAddress(address);
        } catch (SmtpEnvelopeViolationException e) {
            log.warn("RCPT TO envelope violation: {}", e.getMessage());
            writeResponse(ctx, 501, "Syntax error in parameters");
            ctx.close();
            return;
        }

        CustomerPolicy policy = currentPolicy();
        if (direction == MailDirection.INBOUND && policy != null && policy.domains() != null
                && !policy.domains().acceptsRecipient(address)) {
            log.warn("[{}] RCPT TO {} refused: domain not in domains.inbound",
                    config.customerId(), address);
            writeResponse(ctx, 550, "5.7.1 Relaying denied: recipient domain not handled here");
            return;
        }

        session.addRecipient(address);
        session.state(SmtpSessionState.RCPT_TO_RECEIVED);
        writeResponse(ctx, 250, "OK");
    }

    private void handleData(ChannelHandlerContext ctx) {
        if (session.state() != SmtpSessionState.RCPT_TO_RECEIVED) {
            writeResponse(ctx, 503, "Bad sequence of commands");
            return;
        }
        try {
            Path tmp = Files.createTempFile(config.tempDir(), "smtp-", ".eml");
            session.dataFile(tmp);
            OutputStream out = Files.newOutputStream(tmp);
            session.dataStream(out);
            // Our trace header goes first (RFC 5321 §4.4), so the scanners, the quarantine copy
            // and a release all see it. It doesn't count against the sender's size limit.
            String id = newMessageId();
            out.write(ReceivedHeader.bytes(ReceivedHeader.build(session.heloName(), session.extendedHelo(),
                    clientAddress(ctx), config.hostname(), session.tlsInfo(), session.authenticated(), id,
                    session.recipients(), ZonedDateTime.now(ZoneOffset.UTC))));
            log.debug("[{}] DATA from {} id={}", config.customerId(), ctx.channel().remoteAddress(), id);
            session.dataLimit(maxMessageBytes());
            session.state(SmtpSessionState.DATA_RECEIVING);
            writeResponse(ctx, 354, "End data with <CR><LF>.<CR><LF>");
        } catch (IOException e) {
            log.error("Failed to create temp file for DATA", e);
            writeResponse(ctx, 451, "Local error processing message");
            ctx.close();
        }
    }

    private void handleRset(ChannelHandlerContext ctx) {
        cleanupDataFile();
        session.resetEnvelope();
        writeResponse(ctx, 250, "OK");
    }

    private void handleQuit(ChannelHandlerContext ctx) {
        session.state(SmtpSessionState.QUIT);
        cleanupDataFile();
        writeResponse(ctx, 221, "Bye");
        ctx.close();
    }

    // -------------------------------------------------------------------------
    // DATA mode — one line per call, CRLF has been stripped by LineBasedFrameDecoder
    // -------------------------------------------------------------------------

    private void handleDataLine(ChannelHandlerContext ctx, ByteBuf buf, int len, boolean crlf) {
        int start = buf.readerIndex();
        boolean leadingDot = len > 0 && buf.getByte(start) == '.';

        // RFC 5321 §4.1.1.4: only CRLF "." CRLF ends DATA. A "." line next to a bare LF is
        // content (it is dot-stuffed again on relay), so a second transaction can't be
        // smuggled inside the message (CVE-2023-51764 class).
        boolean previousCrlf = session.lastDataLineCrlf();
        session.lastDataLineCrlf(crlf);
        if (len == 1 && leadingDot && crlf && previousCrlf) {
            finalizeData(ctx);
            return;
        }

        // Dot-unstuffing (RFC 5321 §4.5.2): a line starting with "." loses that first ".".
        int offset = leadingDot ? 1 : 0;
        int n = len - offset;

        if (session.dataOversize()) {
            return;   // already over the limit: read to the end, keep nothing
        }

        try {
            OutputStream out = session.dataStream();
            session.addDataBytes(n + 2L);
            if (session.dataBytes() > session.dataLimit()) {
                // Stop writing, but keep reading until "." so the reply lines up (RFC 5321 §4.5.3.1.10).
                session.dataOversize(true);
                out.close();
                session.dataStream(null);
                return;
            }
            // Raw bytes, line ending normalised to CRLF.
            buf.getBytes(start + offset, out, n);
            out.write('\r');
            out.write('\n');
        } catch (IOException e) {
            log.error("Failed to write DATA line to temp file", e);
            writeResponse(ctx, 451, "Local error processing message");
            ctx.close();
            cleanupDataFile();
        }
    }

    private void finalizeData(ChannelHandlerContext ctx) {
        if (session.dataOversize()) {
            log.warn("[{}] Message from {} refused: over {} bytes",
                    config.customerId(), session.sender(), session.dataLimit());
            cleanupDataFile();
            session.resetEnvelope();
            writeResponse(ctx, 552, "5.3.4 Message size exceeds fixed maximum message size");
            return;
        }
        try {
            session.dataStream().close();
            session.dataStream(null);
        } catch (IOException e) {
            log.warn("Failed to close temp file stream", e);
        }

        session.state(SmtpSessionState.DATA_COMPLETE);

        EmailEnvelope envelope = new EmailEnvelope(
                config.customerId(),
                direction,
                session.sender(),
                List.copyOf(session.recipients()),
                extractMessageId(session.dataFile()),
                fileSizeOrZero(session.dataFile()),
                Instant.now(),
                session.tlsInfo()
        );

        Path dataFile = session.dataFile();
        session.dataFile(null); // session no longer owns the file

        // Scan → relay on a virtual thread (scan orchestrator and relay both block)
        Thread.ofVirtual().start(() -> scanAndRelay(ctx, envelope, dataFile));
    }

    // -------------------------------------------------------------------------
    // Scan + Relay (runs on virtual thread)
    // -------------------------------------------------------------------------

    private void scanAndRelay(ChannelHandlerContext ctx, EmailEnvelope envelope, Path dataFile) {
        if (metrics != null) metrics.incReceived(envelope.direction(), envelope.receivedTls());
        ScanRequest scanRequest = null;
        boolean delivered = false;
        try {
            CustomerPolicy activePolicy = policyHolder != null ? policyHolder.current() : null;
            List<ScanResult> results = List.of();
            if (scanOrchestrator != null) {
                // Only the engines the policy enables run; no policy (passthrough) runs them all.
                scanRequest = new ScanRequest(envelope, dataFile)
                        .withDomains(activePolicy != null ? activePolicy.domains() : null);
                results = scanOrchestrator.scan(scanRequest, activePolicy != null ? activePolicy.scanning() : null);
                if (metrics != null) {
                    for (ScanResult r : results) {
                        if (r instanceof ScanResult.Unscanned u) {
                            metrics.incAiUnscanned(envelope.direction(), u.reason());
                        }
                    }
                }
            }

            if (policyHolder != null && activePolicy == null) {
                // A policy source is configured but nothing valid is loaded: never relay unscanned.
                if (metrics != null) metrics.incDeferred(envelope.direction());
                ctx.executor().execute(() -> {
                    session.resetEnvelope();
                    writeResponse(ctx, 451, DEFERRED_MESSAGE);
                });
                return;
            }

            // With a policy, evaluate and dispatch via the action dispatcher. Without a policy
            // source (local dev passthrough), relay unconditionally.
            if (activePolicy != null && policyEvaluator != null && actionDispatcher != null) {
                CustomerPolicy policy = activePolicy;
                PolicyDecision decision = policyEvaluator.evaluate(policy, results, envelope.direction(),
                        TlsInfo.classOf(envelope.receivedTls()));
                log.info("[{}] Policy decision={} rule={} from={}",
                        envelope.customerId(), decision.action(),
                        decision.matchedRule() != null ? decision.matchedRule().name() : "<none>",
                        envelope.sender());

                if (decision.deferForScanFailure()) {
                    // Fail closed: an engine couldn't scan the message and no rule holds it
                    // back, so the sender retries later rather than us relaying it unscanned.
                    log.warn("[{}] Deferring message from {}: not fully scanned ({})",
                            envelope.customerId(), envelope.sender(), failedEngines(decision.scanResults()));
                    if (metrics != null) metrics.incDeferred(envelope.direction(), "scan_failed");
                    ctx.executor().execute(() -> {
                        session.resetEnvelope();
                        writeResponse(ctx, 451, SCAN_FAILED_MESSAGE);
                    });
                    return;
                }

                ActionOutcome outcome = actionDispatcher.dispatch(envelope, dataFile, decision);
                delivered = outcome.smtpCode() == 250 && outcome.quarantineId() == null
                        && outcome.action() != PolicyAction.REJECT && outcome.action() != PolicyAction.QUARANTINE;
                if (metrics != null) metrics.recordDecision(decision.action(), envelope.direction());
                ctx.executor().execute(() -> {
                    session.resetEnvelope();
                    writeResponse(ctx, outcome.smtpCode(), outcome.smtpMessage());
                });
            } else {
                relayAndRespond(ctx, envelope, dataFile);
                return; // relayAndRespond cleans up the data file
            }
        } catch (Exception e) {
            log.error("[{}] Scan/policy pipeline failed: {}", envelope.customerId(), e.getMessage());
            ctx.executor().execute(() -> {
                // The failed DATA ends the transaction (RFC 5321 §3.3): the client may retry
                // with a new MAIL FROM, without RSET.
                session.resetEnvelope();
                writeResponse(ctx, 451, "Processing failed — try again later");
            });
        } finally {
            // Before the file goes: engines that keep per-message state (sender history) act on it.
            if (scanRequest != null) scanOrchestrator.finished(scanRequest, delivered);
            deleteQuietly(dataFile);
        }
    }

    private static final String SCAN_FAILED_MESSAGE = "4.7.0 Message could not be scanned, try again later";

    private static String failedEngines(List<ScanResult> results) {
        return String.join(", ", results.stream()
                .filter(r -> r instanceof ScanResult.EngineFailed)
                .map(r -> r.engineName() + ": " + ((ScanResult.EngineFailed) r).reason())
                .toList());
    }

    private void relayAndRespond(ChannelHandlerContext ctx, EmailEnvelope envelope, Path dataFile) {
        try {
            relayClient.relay(envelope, dataFile);
            if (metrics != null) metrics.recordDecision(null, envelope.direction());
            ctx.executor().execute(() -> {
                session.resetEnvelope();
                writeResponse(ctx, 250, "OK: Message accepted for delivery");
            });
        } catch (Exception e) {
            log.error("[{}] Relay failed from {}: {}", envelope.customerId(), envelope.sender(), e.getMessage());
            ctx.executor().execute(() -> {
                session.resetEnvelope();
                writeResponse(ctx, 451, "Relay failed — try again later");
            });
        } finally {
            deleteQuietly(dataFile);
        }
    }

    // -------------------------------------------------------------------------
    // Response helpers
    // -------------------------------------------------------------------------

    private static void writeResponse(ChannelHandlerContext ctx, int code, String detail) {
        String response = code + " " + detail + "\r\n";
        ctx.writeAndFlush(Unpooled.copiedBuffer(response, StandardCharsets.UTF_8));
    }

    private static void writeResponseAndClose(ChannelHandlerContext ctx, int code, String detail) {
        ctx.writeAndFlush(Unpooled.copiedBuffer(code + " " + detail + "\r\n", StandardCharsets.UTF_8))
                .addListener(ChannelFutureListener.CLOSE);
    }

    private static void writeMultilineResponse(ChannelHandlerContext ctx, int code, String... lines) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < lines.length; i++) {
            sb.append(code);
            sb.append(i < lines.length - 1 ? '-' : ' ');
            sb.append(lines[i]).append("\r\n");
        }
        ctx.writeAndFlush(Unpooled.copiedBuffer(sb, StandardCharsets.UTF_8));
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private void cleanupDataFile() {
        try {
            OutputStream os = session.dataStream();
            if (os != null) { os.close(); session.dataStream(null); }
        } catch (IOException ignored) {}
        deleteQuietly(session.dataFile());
        session.dataFile(null);
    }

    /**
     * The {@code SIZE=} parameter of a MAIL FROM (RFC 1870), or {@code -1} when absent or
     * unparsable. {@code param} is everything after {@code FROM:}.
     */
    static long declaredSize(String param) {
        String trimmed = param.trim();
        int end = trimmed.startsWith("<") ? trimmed.indexOf('>') : trimmed.indexOf(' ');
        String rest = end >= 0 ? trimmed.substring(end + 1) : "";
        for (String token : rest.trim().split("\\s+")) {
            if (token.regionMatches(true, 0, "SIZE=", 0, 5)) {
                try {
                    return Long.parseLong(token.substring(5));
                } catch (NumberFormatException e) {
                    return -1;
                }
            }
        }
        return -1;
    }

    private static void deleteQuietly(Path path) {
        if (path != null) {
            try { Files.deleteIfExists(path); } catch (IOException ignored) {}
        }
    }

    private static String extractMessageId(Path dataFile) {
        if (dataFile == null) return "<unknown@smtp-proxy>";
        // Latin-1 maps every byte, so 8-bit headers can't make the read fail.
        try (var reader = Files.newBufferedReader(dataFile, StandardCharsets.ISO_8859_1)) {
            String line;
            int linesRead = 0;
            while ((line = reader.readLine()) != null && linesRead++ < 50) {
                if (line.isBlank()) break;
                if (line.toLowerCase().startsWith("message-id:")) {
                    return line.substring("message-id:".length()).trim();
                }
            }
        } catch (IOException ignored) {}
        return "<unknown@smtp-proxy>";
    }

    private static long fileSizeOrZero(Path path) {
        if (path == null) return 0;
        try { return Files.size(path); } catch (IOException e) { return 0; }
    }
}
