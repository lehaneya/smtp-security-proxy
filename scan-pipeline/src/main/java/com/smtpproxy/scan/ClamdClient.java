package com.smtpproxy.scan;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Minimal clamd {@code INSTREAM} client (clamd's own protocol), optionally over TLS.
 *
 * <p>clamd has no TLS of its own; with {@code tls} on, the client expects a TLS terminator
 * (a ghostunnel sidecar next to clamd) and verifies its certificate against the JVM default
 * trust, which includes the internal CA when {@code INTERNAL_CA_FILE} is set. Replaces
 * clamav4j, whose {@code SocketChannel} can't be wrapped in TLS and which read the reply
 * with a single unbounded {@code read}.
 */
final class ClamdClient {

    /** clamd's default {@code StreamMaxLength} chunking is fine with 64 KiB chunks. */
    private static final int CHUNK = 64 * 1024;
    private static final int MAX_REPLY = 4096;
    private static final byte[] INSTREAM = "zINSTREAM\0".getBytes(StandardCharsets.US_ASCII);

    private final String host;
    private final int port;
    private final int timeoutMs;
    private final SSLSocketFactory tls;     // null = plain TCP

    ClamdClient(String host, int port, int timeoutMs, SSLSocketFactory tls) {
        this.host = host;
        this.port = port;
        this.timeoutMs = timeoutMs;
        this.tls = tls;
    }

    /** Streams {@code data} to clamd and returns its reply, without the trailing NUL. */
    String scan(InputStream data) throws IOException {
        try (Socket socket = connect()) {
            OutputStream raw = socket.getOutputStream();
            DataOutputStream out = new DataOutputStream(new java.io.BufferedOutputStream(raw, CHUNK + 4));
            out.write(INSTREAM);
            byte[] buf = new byte[CHUNK];
            int n;
            while ((n = data.read(buf)) > 0) {
                out.writeInt(n);
                out.write(buf, 0, n);
            }
            out.writeInt(0);
            out.flush();
            return readReply(socket.getInputStream());
        }
    }

    private Socket connect() throws IOException {
        Socket plain = new Socket();
        try {
            plain.connect(new InetSocketAddress(host, port), timeoutMs);
            plain.setSoTimeout(timeoutMs);
            if (tls == null) return plain;
            SSLSocket s = (SSLSocket) tls.createSocket(plain, host, port, true);
            SSLParameters p = s.getSSLParameters();
            p.setEndpointIdentificationAlgorithm("HTTPS");     // certificate must name host
            if (!host.matches("[0-9.]+") && host.indexOf(':') < 0) {
                p.setServerNames(List.of(new SNIHostName(host)));
            }
            s.setSSLParameters(p);
            s.setSoTimeout(timeoutMs);
            s.startHandshake();
            return s;
        } catch (IOException e) {
            plain.close();
            throw e;
        }
    }

    /** Reads up to the NUL that ends a {@code z}-prefixed command's reply (or EOF). */
    static String readReply(InputStream in) throws IOException {
        ByteArrayOutputStream reply = new ByteArrayOutputStream(64);
        int b;
        while ((b = in.read()) != -1 && b != 0) {
            if (reply.size() >= MAX_REPLY) throw new IOException("clamd reply too long");
            reply.write(b);
        }
        if (reply.size() == 0) throw new IOException("clamd closed the connection without a reply");
        return reply.toString(StandardCharsets.US_ASCII).trim();
    }
}
