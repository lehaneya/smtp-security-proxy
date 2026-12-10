package com.smtpproxy.common.relay;

import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.tls.InternalTrust;
import com.smtpproxy.common.tls.NamedGroups;
import com.smtpproxy.common.tls.TlsGroups;
import com.smtpproxy.common.tls.TlsInfo;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.BiConsumer;

/**
 * Relays a validated message to the upstream MTA over an SMTP session, upgrading it with
 * STARTTLS according to {@link SmtpRelayConfig#tls()}.
 *
 * <p>Pure Java Socket implementation — deliberately avoiding Jakarta Mail to eliminate
 * <strong>CVE-2025-7962</strong>. SMTP commands are emitted as discrete method calls,
 * never as raw interpolated strings.
 *
 * <p>Designed to run on a virtual thread. Blocking I/O is safe because the caller uses
 * {@link java.util.concurrent.Executors#newVirtualThreadPerTaskExecutor()}.
 */
public class SmtpRelayClient {

    private static final Logger log = LoggerFactory.getLogger(SmtpRelayClient.class);

    static final int CONNECT_TIMEOUT_MS = 30_000;
    /** RFC 5321 4.5.3.2 suggests minutes per command; 5 min covers the DATA-end wait. */
    static final int READ_TIMEOUT_MS = 300_000;

    private final SmtpRelayConfig config;
    private final TrustManager[] trust;          // null = what the JVM default context trusts

    /** Presented when an upstream asks for a client certificate; {@code null} = none. */
    private static volatile ClientCertificate clientCertificate;

    /** Told about every delivered message's relay hop: its TLS, or {@code null} for plain text. */
    private static volatile BiConsumer<EmailEnvelope, TlsInfo> tlsObserver = (e, t) -> {};

    /** Registers the process-wide observer of relay TLS (metrics). */
    public static void observeTls(BiConsumer<EmailEnvelope, TlsInfo> observer) {
        tlsObserver = observer != null ? observer : (e, t) -> {};
    }

    /**
     * Sets the certificate every relay hop in this process presents when the upstream asks for
     * one (Phase 11: Exchange Online ties connector mail to a tenant by it), or clears it with
     * {@code null}. Process-wide because a proxy serves one tenant and builds a relay client per
     * message from the live policy. Upstreams that don't ask never see it.
     */
    public static void useClientCertificate(ClientCertificate certificate) {
        clientCertificate = certificate;
    }

    /** The certificate set by {@link #useClientCertificate}, or {@code null}. */
    public static ClientCertificate clientCertificate() {
        return clientCertificate;
    }

    public SmtpRelayClient(SmtpRelayConfig config) {
        this(config, null);
    }

    /**
     * @param trust trust managers that verify the upstream certificate; {@code null} means what
     *              the JVM default context trusts (system CAs, plus the internal CA once
     *              {@link InternalTrust#installFromEnvironment()} has run)
     */
    public SmtpRelayClient(SmtpRelayConfig config, TrustManager[] trust) {
        this.config = config;
        this.trust = trust != null ? trust.clone() : null;
    }

    public SmtpRelayConfig config() {
        return config;
    }

    public TlsInfo relay(EmailEnvelope envelope, Path dataFile) throws IOException {
        return relay(envelope, dataFile, List.of());
    }

    /**
     * Relays the message, prepending {@code extraHeaders} (each "Name: value", no CRLF)
     * to the message body. Used by TAG_AND_FORWARD and the quarantine release worker.
     *
     * @return what the relay hop's TLS negotiated, or {@code null} if it was plain text
     */
    public TlsInfo relay(EmailEnvelope envelope, Path dataFile, List<String> extraHeaders) throws IOException {
        log.debug("[{}] Relaying message from {} to {} recipients via {}:{} tls={}",
                envelope.customerId(), envelope.sender(), envelope.recipients().size(),
                config.relayHost(), config.relayPort(), config.tls());

        Opened o = open(envelope.customerId(), CONNECT_TIMEOUT_MS, READ_TIMEOUT_MS);
        Socket socket = o.socket();
        try {
            Session s = o.session();
            TlsInfo tlsInfo = o.tls();

            sendCommand(s.writer, "MAIL FROM:<" + envelope.sender() + ">");
            expectCode(s.reader, 250, "MAIL FROM");

            for (String recipient : envelope.recipients()) {
                sendCommand(s.writer, "RCPT TO:<" + recipient + ">");
                expectCode(s.reader, 250, "RCPT TO " + recipient);
            }

            sendCommand(s.writer, "DATA");
            expectCode(s.reader, 354, "DATA start");

            if (extraHeaders != null) {
                for (String header : extraHeaders) {
                    if (header == null || header.isBlank()) continue;
                    s.writer.write(header);
                    s.writer.write("\r\n");
                }
            }
            s.writer.flush();
            // The body goes out as raw bytes: 8BITMIME content need not be valid UTF-8.
            streamMessageData(s.out, dataFile);
            s.out.write(DATA_END);
            s.out.flush();
            expectCode(s.reader, 250, "DATA end");

            quietQuit(s);

            log.info("[{}] Relayed message from {} (size {}B) to {} recipients via {}:{} tls={} kex={}",
                    envelope.customerId(), envelope.sender(),
                    envelope.sizeBytes(), envelope.recipients().size(),
                    config.relayHost(), config.relayPort(),
                    tlsInfo != null ? tlsInfo : "none", TlsInfo.classOf(tlsInfo).label());
            try {
                tlsObserver.accept(envelope, tlsInfo);
            } catch (RuntimeException e) {
                log.debug("Relay TLS observer failed: {}", e.getMessage());
            }
            return tlsInfo;
        } finally {
            try { socket.close(); } catch (IOException ignored) {}
        }
    }

    /**
     * Connects, greets and upgrades with STARTTLS as configured, then quits without sending mail:
     * a pre-flight check of what a relay hop would negotiate. With {@code requirePqcKeyExchange}
     * the handshake offers only TLS 1.3 and hybrid groups, so it fails against an upstream that
     * can't do a hybrid key exchange, exactly as a delivery would.
     *
     * @param timeout connect timeout, and read timeout for each reply and the handshake
     * @return what the handshake negotiated, or {@code null} when the mode is
     *         {@code OPPORTUNISTIC} and the upstream doesn't offer STARTTLS
     * @throws IOException when the upstream can't be reached, doesn't offer STARTTLS, its
     *                     certificate doesn't verify, or the handshake fails
     * @throws IllegalStateException when the config's TLS mode is {@code NONE}
     */
    public TlsInfo checkTls(Duration timeout) throws IOException {
        if (config.tls() == SmtpRelayConfig.TlsMode.NONE) {
            throw new IllegalStateException("checkTls needs a TLS mode other than NONE");
        }
        int ms = (int) Math.min(Integer.MAX_VALUE, Math.max(1, timeout.toMillis()));
        Opened o = open("tls-check", ms, ms);
        try {
            quietQuit(o.session());
            return o.tls();
        } finally {
            try { o.socket().close(); } catch (IOException ignored) {}
        }
    }

    /** The socket (plain or TLS), its reader/writer and the negotiated TLS ({@code null} if plain). */
    private record Opened(Socket socket, Session session, TlsInfo tls) {}

    /**
     * Connects, reads the greeting, sends EHLO and upgrades with STARTTLS according to the config,
     * ready for MAIL FROM. Closes the socket itself when it throws.
     */
    private Opened open(String logId, int connectTimeoutMs, int readTimeoutMs) throws IOException {
        Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(config.relayHost(), config.relayPort()), connectTimeoutMs);
            socket.setSoTimeout(readTimeoutMs);
            Session s = new Session(socket);

            expectCode(s.reader, 220, "upstream greeting");

            sendCommand(s.writer, "EHLO", config.hostname());
            List<String> capabilities = readMultilineResponse(s.reader, 250, "EHLO");

            TlsInfo tlsInfo = null;
            if (config.tls() != SmtpRelayConfig.TlsMode.NONE) {
                if (offersStartTls(capabilities)) {
                    sendCommand(s.writer, "STARTTLS");
                    expectCode(s.reader, 220, "STARTTLS");
                    // Anything already buffered was sent before the handshake: a STARTTLS
                    // command-injection attempt (CVE-2011-0411 class). Never carry it over.
                    if (s.reader.ready()) {
                        throw new IOException("Upstream sent data after 220 STARTTLS — aborting");
                    }
                    SniffingSocket tap = new SniffingSocket(socket);
                    SSLSocket tls = startTls(tap, readTimeoutMs);
                    socket = tls;
                    s = new Session(socket);
                    tlsInfo = TlsInfo.of(tls.getSession(), tap.result());
                    if (config.requirePqcKeyExchange() && !negotiatedPqc(tlsInfo)) {
                        quietQuit(s);
                        throw new IOException("Post-quantum key exchange required but "
                                + config.relayHost() + ":" + config.relayPort() + " negotiated " + tlsInfo);
                    }

                    // RFC 3207: discard pre-TLS state and greet again.
                    sendCommand(s.writer, "EHLO", config.hostname());
                    readMultilineResponse(s.reader, 250, "EHLO after STARTTLS");
                } else if (config.tls() == SmtpRelayConfig.TlsMode.REQUIRED) {
                    quietQuit(s);
                    throw new IOException("STARTTLS required but not offered by "
                            + config.relayHost() + ":" + config.relayPort());
                } else {
                    log.warn("[{}] Upstream {}:{} does not offer STARTTLS — relaying in plain text",
                            logId, config.relayHost(), config.relayPort());
                }
            }
            return new Opened(socket, s, tlsInfo);
        } catch (IOException | RuntimeException e) {
            try { socket.close(); } catch (IOException ignored) {}
            throw e;
        }
    }

    /** Reader/writer pair over the current (plain or TLS) socket. */
    private static final class Session {
        final BufferedReader reader;
        final OutputStream out;          // raw bytes (message body)
        final BufferedWriter writer;     // commands; flush before writing to out

        Session(Socket socket) throws IOException {
            this.reader = new BufferedReader(
                    new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
            this.out = new BufferedOutputStream(socket.getOutputStream());
            this.writer = new BufferedWriter(new OutputStreamWriter(out, StandardCharsets.UTF_8));
        }
    }

    private static final byte[] CRLF = {'\r', '\n'};
    private static final byte[] DATA_END = {'.', '\r', '\n'};

    private static void quietQuit(Session s) {
        try {
            sendCommand(s.writer, "QUIT");
            readLine(s.reader);
        } catch (IOException ignored) {
            // the message (if any) is already accepted; QUIT is a courtesy
        }
    }

    static boolean offersStartTls(List<String> ehloLines) {
        for (String line : ehloLines) {
            if (line.length() > 4
                    && line.substring(4).trim().toUpperCase(Locale.ROOT).equals("STARTTLS")) {
                return true;
            }
        }
        return false;
    }

    private SSLSocket startTls(Socket plain, int readTimeoutMs) throws IOException {
        boolean verify = !config.allowUnverifiedTls();
        if (!verify) {
            log.warn("Relay {}:{} has allowUnverifiedTls set: its certificate is not checked",
                    config.relayHost(), config.relayPort());
        }
        ClientCertificate cert = clientCertificate;
        SSLContext ctx;
        try {
            if (!verify) {
                ctx = contextWith(cert, new TrustManager[]{ACCEPT_ALL});
            } else if (cert == null && trust == null) {
                ctx = SSLContext.getDefault();
            } else {
                ctx = contextWith(cert, trust != null ? trust : InternalTrust.trustManagers());
            }
        } catch (GeneralSecurityException e) {
            throw new IOException("Cannot initialise TLS: " + e.getMessage(), e);
        }

        SSLSocket tls = (SSLSocket) ctx.getSocketFactory()
                .createSocket(plain, config.relayHost(), config.relayPort(), true);
        tls.setUseClientMode(true);
        SSLParameters params = tls.getSSLParameters();
        if (verify) {
            // Check the certificate names relayHost, not just that it chains to a trusted CA.
            params.setEndpointIdentificationAlgorithm("HTTPS");
        }
        if (isDnsName(config.relayHost())) {
            params.setServerNames(List.of(new SNIHostName(config.relayHost())));
        }
        if (config.requirePqcKeyExchange()) {
            // TLS 1.3 only: TLS 1.2 has no ML-KEM groups, and a DHE or RSA key exchange there
            // ignores the group list. With 1.3 and only hybrid groups on offer, a handshake that
            // completes has used one of them.
            params.setProtocols(new String[] {"TLSv1.3"});
            params.setNamedGroups(TlsGroups.postQuantumOnly());
        } else {
            TlsGroups.apply(params);    // hybrid post-quantum group first (SMTP_TLS_NAMED_GROUPS)
        }
        tls.setSSLParameters(params);
        tls.setSoTimeout(readTimeoutMs);
        tls.startHandshake();
        return tls;
    }

    /**
     * Whether a hop that required post-quantum TLS got it. The handshake settles it (TLS 1.3 with
     * only hybrid groups offered); the group read from the ServerHello is a second check, and a
     * group that couldn't be read doesn't refuse a hop the handshake already secured.
     */
    static boolean negotiatedPqc(TlsInfo info) {
        if (!"TLSv1.3".equals(info.protocol())) return false;
        return info.namedGroup() == null || NamedGroups.isHybridPostQuantum(info.namedGroup());
    }

    private static boolean isDnsName(String host) {
        return host.indexOf(':') < 0 && !host.matches("[0-9.]+");
    }

    /** Encrypts without authenticating the peer; only for {@code allowUnverifiedTls}. */
    private static final TrustManager ACCEPT_ALL = new X509TrustManager() {
        @Override public void checkClientTrusted(X509Certificate[] chain, String authType) {}
        @Override public void checkServerTrusted(X509Certificate[] chain, String authType) {}
        @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    };

    /** A context with the client certificate (if any) and the given trust. */
    private static SSLContext contextWith(ClientCertificate cert, TrustManager[] trustManagers)
            throws GeneralSecurityException {
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(cert != null ? new KeyManager[]{cert.keyManager()} : null, trustManagers, null);
        return ctx;
    }

    /**
     * Writes the message as CRLF lines with leading dots stuffed (RFC 5321 §4.5.2). LF, CR and
     * CRLF all end a line, so no bare CR or LF reaches the upstream: a lenient upstream can't
     * read a stray {@code "\r."} or {@code "\n."} as the end of DATA. Other bytes pass unchanged.
     */
    static void streamMessageData(OutputStream out, Path dataFile) throws IOException {
        try (InputStream in = new BufferedInputStream(Files.newInputStream(dataFile))) {
            ByteArrayOutputStream line = new ByteArrayOutputStream(1024);
            boolean pending = false;        // bytes since the last line end
            int b;
            while ((b = in.read()) != -1) {
                if (b == '\n' || b == '\r') {
                    writeLine(out, line);
                    pending = false;
                    if (b == '\r') {
                        in.mark(1);
                        if (in.read() != '\n') in.reset();   // CRLF counts as one line end
                    }
                } else {
                    line.write(b);
                    pending = true;
                }
            }
            if (pending) writeLine(out, line);
        }
        out.flush();
    }

    private static void writeLine(OutputStream out, ByteArrayOutputStream line) throws IOException {
        byte[] bytes = line.toByteArray();
        if (bytes.length > 0 && bytes[0] == '.') {
            out.write('.');
        }
        out.write(bytes);
        out.write(CRLF);
        line.reset();
    }

    private static void sendCommand(BufferedWriter writer, String command, String... args) throws IOException {
        StringBuilder sb = new StringBuilder(command);
        for (String arg : args) {
            sb.append(' ').append(arg);
        }
        sb.append("\r\n");
        writer.write(sb.toString());
        writer.flush();
    }

    private static void expectCode(BufferedReader reader, int expected, String context) throws IOException {
        String line = readLine(reader);
        int code = parseCode(line);
        if (code != expected) {
            throw new IOException(
                    "Expected " + expected + " for " + context + " but got: " + line);
        }
    }

    private static List<String> readMultilineResponse(BufferedReader reader, int expected, String context)
            throws IOException {
        List<String> lines = new ArrayList<>();
        String line;
        int code;
        do {
            line = readLine(reader);
            code = parseCode(line);
            if (code < 0) throw new IOException("Unexpected response: " + line);
            lines.add(line);
        } while (line.length() > 3 && line.charAt(3) == '-');

        if (code != expected) {
            throw new IOException("Expected " + expected + " for " + context + " but got: " + line);
        }
        return lines;
    }

    private static String readLine(BufferedReader reader) throws IOException {
        String line = reader.readLine();
        if (line == null) throw new IOException("Connection closed by upstream MTA");
        return line;
    }

    private static int parseCode(String line) {
        if (line == null || line.length() < 3) return -1;
        try {
            return Integer.parseInt(line.substring(0, 3));
        } catch (NumberFormatException e) {
            return -1;
        }
    }
}
