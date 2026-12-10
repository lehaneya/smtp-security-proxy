package com.smtpproxy.scan;

import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ClamdClientTest {

    @Test
    void streamsInstreamChunksAndReadsReply() throws Exception {
        try (FakeClamd clamd = new FakeClamd(new ServerSocket(0), "stream: OK")) {
            byte[] body = new byte[200_000];   // more than one 64 KiB chunk
            String reply = new ClamdClient("localhost", clamd.port(), 5_000, null)
                    .scan(new ByteArrayInputStream(body));
            assertThat(reply).isEqualTo("stream: OK");
            assertThat(clamd.received()).isEqualTo(body.length);
        }
    }

    @Test
    void foundAndErrorRepliesAreReturnedVerbatim() throws Exception {
        try (FakeClamd clamd = new FakeClamd(new ServerSocket(0), "stream: Win.Test.EICAR_HDB-1 FOUND")) {
            assertThat(new ClamdClient("localhost", clamd.port(), 5_000, null)
                    .scan(new ByteArrayInputStream("x".getBytes()))).endsWith("FOUND");
        }
        try (FakeClamd clamd = new FakeClamd(new ServerSocket(0), "INSTREAM size limit exceeded. ERROR")) {
            assertThat(new ClamdClient("localhost", clamd.port(), 5_000, null)
                    .scan(new ByteArrayInputStream("x".getBytes()))).endsWith("ERROR");
        }
    }

    @Test
    void scansOverVerifiedTls() throws Exception {
        try (FakeClamd clamd = new FakeClamd(
                TestTls.serverContext().getServerSocketFactory().createServerSocket(0), "stream: OK")) {
            String reply = new ClamdClient("localhost", clamd.port(), 5_000, trustingTestCa().getSocketFactory())
                    .scan(new ByteArrayInputStream("hello".getBytes()));
            assertThat(reply).isEqualTo("stream: OK");
        }
    }

    @Test
    void tlsRejectsUntrustedCertificate() throws Exception {
        try (FakeClamd clamd = new FakeClamd(
                TestTls.serverContext().getServerSocketFactory().createServerSocket(0), "stream: OK")) {
            SSLContext systemOnly = SSLContext.getInstance("TLS");
            systemOnly.init(null, null, null);
            assertThatThrownBy(() -> new ClamdClient("localhost", clamd.port(), 5_000,
                    systemOnly.getSocketFactory()).scan(new ByteArrayInputStream("x".getBytes())))
                    .isInstanceOf(IOException.class);
        }
    }

    @Test
    void emptyReplyIsAnError() throws Exception {
        try (FakeClamd clamd = new FakeClamd(new ServerSocket(0), null)) {
            assertThatThrownBy(() -> new ClamdClient("localhost", clamd.port(), 5_000, null)
                    .scan(new ByteArrayInputStream("x".getBytes()))).isInstanceOf(IOException.class);
        }
    }

    private static SSLContext trustingTestCa() throws Exception {
        KeyStore ts = KeyStore.getInstance("PKCS12");
        ts.load(null, null);
        try (InputStream in = ClamdClientTest.class.getResourceAsStream("/tls/ca.crt")) {
            ts.setCertificateEntry("ca", CertificateFactory.getInstance("X.509").generateCertificate(in));
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, tmf.getTrustManagers(), null);
        return ctx;
    }

    /** One-connection clamd stand-in: reads zINSTREAM chunks, answers {@code reply} + NUL. */
    private static final class FakeClamd implements AutoCloseable {
        private final ServerSocket server;
        private final CompletableFuture<Integer> received = new CompletableFuture<>();

        FakeClamd(ServerSocket server, String reply) {
            this.server = server;
            Thread.ofVirtual().start(() -> {
                try (Socket s = server.accept()) {
                    DataInputStream in = new DataInputStream(s.getInputStream());
                    byte[] cmd = new byte[10];
                    in.readFully(cmd);
                    if (!"zINSTREAM\0".equals(new String(cmd, StandardCharsets.US_ASCII))) {
                        throw new IOException("bad command");
                    }
                    int total = 0, len;
                    ByteArrayOutputStream sink = new ByteArrayOutputStream();
                    while ((len = in.readInt()) > 0) {
                        sink.write(in.readNBytes(len));
                        total += len;
                    }
                    received.complete(total);
                    if (reply != null) {
                        s.getOutputStream().write((reply + "\0").getBytes(StandardCharsets.US_ASCII));
                        s.getOutputStream().flush();
                    }
                } catch (Exception e) {
                    received.completeExceptionally(e);
                }
            });
        }

        int port() { return server.getLocalPort(); }

        int received() throws Exception { return received.get(5, TimeUnit.SECONDS); }

        @Override public void close() throws IOException { server.close(); }
    }
}
