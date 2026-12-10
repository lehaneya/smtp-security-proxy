package com.smtpproxy.proxy;

import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.tls.TlsInfo;
import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.relay.ClientCertificate;
import com.smtpproxy.common.relay.SmtpRelayClient;
import com.smtpproxy.common.relay.SmtpRelayConfig;
import com.smtpproxy.common.relay.SmtpRelayConfig.TlsMode;
import io.netty.handler.ssl.util.SelfSignedCertificate;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * {@link SmtpRelayClient} STARTTLS behaviour against a minimal scripted upstream MTA.
 */
class SmtpRelayClientStartTlsTest {

    private static SelfSignedCertificate cert;
    private static SSLContext serverContext;
    /** Trusts only the test certificate: stands in for a properly issued upstream cert. */
    private static TrustManager[] trustingTestCert;

    @TempDir Path tmp;
    private FakeUpstream upstream;

    @BeforeAll
    static void certs() throws Exception {
        cert = new SelfSignedCertificate("localhost");
        char[] pw = "changeit".toCharArray();

        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("k", cert.key(), pw, new Certificate[]{cert.cert()});
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, pw);
        serverContext = SSLContext.getInstance("TLS");
        serverContext.init(kmf.getKeyManagers(), null, null);

        KeyStore ts = KeyStore.getInstance("PKCS12");
        ts.load(null, null);
        ts.setCertificateEntry("ca", cert.cert());
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);
        trustingTestCert = tmf.getTrustManagers();
        clientCerts();
    }

    @AfterAll
    static void cleanup() {
        cert.delete();
        clientCert.delete();
        otherCa.delete();
    }

    private static SelfSignedCertificate clientCert;
    private static SelfSignedCertificate otherCa;
    /** Server side that asks for a client certificate and lists a CA that didn't issue ours. */
    private static SSLContext serverAskingForClientCert;

    /** Called from {@link #certs()}: it needs the server certificate made there. */
    static void clientCerts() throws Exception {
        clientCert = new SelfSignedCertificate("smtpproxy.m365.example.test");
        otherCa = new SelfSignedCertificate("some-other-ca.test");
        char[] pw = "changeit".toCharArray();
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("k", cert.key(), pw, new Certificate[]{cert.cert()});
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, pw);
        javax.net.ssl.X509TrustManager anyClient = new javax.net.ssl.X509TrustManager() {
            @Override public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a) {}
            @Override public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) {}
            @Override public java.security.cert.X509Certificate[] getAcceptedIssuers() {
                return new java.security.cert.X509Certificate[]{otherCa.cert()};
            }
        };
        serverAskingForClientCert = SSLContext.getInstance("TLS");
        serverAskingForClientCert.init(kmf.getKeyManagers(), new TrustManager[]{anyClient}, null);
    }

    @AfterEach
    void clearClientCertificate() {
        SmtpRelayClient.useClientCertificate(null);
    }

    @Test
    void presentsTheClientCertificateWhenTheUpstreamAsks() throws Exception {
        SmtpRelayClient.useClientCertificate(ClientCertificate.load(
                clientCert.certificate().toPath(), clientCert.privateKey().toPath()));
        upstream = new FakeUpstream(true, false, null, null, true);
        relay(TlsMode.REQUIRED, trustingTestCert);
        assertThat(upstream.result()).isEqualTo(Delivery.TLS);
        assertThat(upstream.clientCertificate()).isEqualTo(clientCert.cert());
    }

    @Test
    void presentsTheClientCertificateWithTheDefaultTrust() throws Exception {
        // No trust managers given: the default trust is used and refuses the self-signed
        // upstream, but only after the client certificate context was built without error.
        SmtpRelayClient.useClientCertificate(ClientCertificate.load(
                clientCert.certificate().toPath(), clientCert.privateKey().toPath()));
        upstream = new FakeUpstream(true, false, null, null, true);
        assertThatThrownBy(() -> relay(TlsMode.REQUIRED, null)).isInstanceOf(IOException.class);
        assertThat(upstream.result()).isEqualTo(Delivery.NONE);
    }

    @Test
    void sendsNoClientCertificateWhenNoneIsSet() throws Exception {
        upstream = new FakeUpstream(true, false, null, null, true);
        // The upstream only *wants* a certificate, so the hop still completes without one.
        relay(TlsMode.REQUIRED, trustingTestCert);
        assertThat(upstream.result()).isEqualTo(Delivery.TLS);
        assertThat(upstream.clientCertificate()).isNull();
    }

    @Test
    void presentsTheClientCertificateOnAnUnverifiedHop() throws Exception {
        SmtpRelayClient.useClientCertificate(ClientCertificate.load(
                clientCert.certificate().toPath(), clientCert.privateKey().toPath()));
        upstream = new FakeUpstream(true, false, null, null, true);
        new SmtpRelayClient(new SmtpRelayConfig("proxy.test", "localhost", upstream.port(), TlsMode.REQUIRED, true))
                .relay(envelope(), message());
        assertThat(upstream.clientCertificate()).isEqualTo(clientCert.cert());
    }

    @AfterEach
    void stop() throws IOException {
        if (upstream != null) upstream.close();
    }

    @Test
    void opportunisticUpgradesWhenOffered() throws Exception {
        upstream = new FakeUpstream(true, false);
        relay(TlsMode.OPPORTUNISTIC, trustingTestCert);
        assertThat(upstream.result()).isEqualTo(Delivery.TLS);
    }

    @Test
    void reportsHybridPostQuantumKeyExchange() throws Exception {
        upstream = new FakeUpstream(true, false);
        TlsInfo info = relayInfo(TlsMode.REQUIRED);
        assertThat(info.protocol()).isEqualTo("TLSv1.3");
        assertThat(info.namedGroup()).isEqualTo("X25519MLKEM768");
        assertThat(info.kexClass()).isEqualTo(TlsInfo.KexClass.PQC);
    }

    @Test
    void reportsClassicalKeyExchangeWhenUpstreamLacksPqc() throws Exception {
        upstream = new FakeUpstream(true, false, new String[]{"x25519", "secp256r1"});
        TlsInfo info = relayInfo(TlsMode.REQUIRED);
        assertThat(info.namedGroup()).isEqualTo("x25519");
        assertThat(info.kexClass()).isEqualTo(TlsInfo.KexClass.CLASSICAL);
    }

    @Test
    void requirePqcDeliversOverHybridKeyExchange() throws Exception {
        upstream = new FakeUpstream(true, false);
        TlsInfo info = new SmtpRelayClient(new SmtpRelayConfig("proxy.test", "localhost", upstream.port(),
                TlsMode.OPPORTUNISTIC, false, true), trustingTestCert).relay(envelope(), message());
        assertThat(info.namedGroup()).isEqualTo("X25519MLKEM768");
        assertThat(upstream.result()).isEqualTo(Delivery.TLS);
    }

    @Test
    void requirePqcRefusesAClassicalOnlyUpstream() throws Exception {
        upstream = new FakeUpstream(true, false, new String[]{"x25519", "secp256r1"});
        SmtpRelayClient client = new SmtpRelayClient(new SmtpRelayConfig("proxy.test", "localhost",
                upstream.port(), TlsMode.OPPORTUNISTIC, false, true), trustingTestCert);
        assertThatThrownBy(() -> client.relay(envelope(), message())).isInstanceOf(IOException.class);
        assertThat(upstream.result()).isEqualTo(Delivery.NONE);
    }

    @Test
    void requirePqcRefusesATls12OnlyUpstream() throws Exception {
        // TLS 1.2 has no ML-KEM groups; the relay offers only TLS 1.3, so the handshake fails.
        upstream = new FakeUpstream(true, false, null, new String[]{"TLSv1.2"});
        SmtpRelayClient client = new SmtpRelayClient(new SmtpRelayConfig("proxy.test", "localhost",
                upstream.port(), TlsMode.OPPORTUNISTIC, false, true), trustingTestCert);
        assertThatThrownBy(() -> client.relay(envelope(), message())).isInstanceOf(IOException.class);
        assertThat(upstream.result()).isEqualTo(Delivery.NONE);
    }

    @Test
    void requirePqcRefusesAnUpstreamWithoutStartTls() throws Exception {
        upstream = new FakeUpstream(false, false);
        SmtpRelayClient client = new SmtpRelayClient(new SmtpRelayConfig("proxy.test", "localhost",
                upstream.port(), TlsMode.NONE, false, true), trustingTestCert);
        assertThatThrownBy(() -> client.relay(envelope(), message()))
                .isInstanceOf(IOException.class).hasMessageContaining("STARTTLS required");
    }

    @Test
    void checkTlsReportsHybridKeyExchangeWithoutSendingMail() throws Exception {
        upstream = new FakeUpstream(true, false);
        TlsInfo info = new SmtpRelayClient(new SmtpRelayConfig("proxy.test", "localhost", upstream.port(),
                TlsMode.REQUIRED, false, true), trustingTestCert).checkTls(java.time.Duration.ofSeconds(5));
        assertThat(info.protocol()).isEqualTo("TLSv1.3");
        assertThat(info.namedGroup()).isEqualTo("X25519MLKEM768");
        // The check quits after the handshake; no message goes through.
        assertThat(upstream.result()).isEqualTo(Delivery.NONE);
    }

    @Test
    void checkTlsWithPqcRequiredFailsAgainstAClassicalOnlyUpstream() throws Exception {
        upstream = new FakeUpstream(true, false, new String[]{"x25519", "secp256r1"});
        SmtpRelayClient client = new SmtpRelayClient(new SmtpRelayConfig("proxy.test", "localhost",
                upstream.port(), TlsMode.REQUIRED, false, true), trustingTestCert);
        assertThatThrownBy(() -> client.checkTls(java.time.Duration.ofSeconds(5))).isInstanceOf(IOException.class);
    }

    @Test
    void checkTlsReportsTheClassicalGroupOfAClassicalOnlyUpstream() throws Exception {
        upstream = new FakeUpstream(true, false, new String[]{"x25519", "secp256r1"});
        TlsInfo info = new SmtpRelayClient(new SmtpRelayConfig("proxy.test", "localhost", upstream.port(),
                TlsMode.REQUIRED), trustingTestCert).checkTls(java.time.Duration.ofSeconds(5));
        assertThat(info.namedGroup()).isEqualTo("x25519");
    }

    @Test
    void checkTlsNeedsStartTls() throws Exception {
        upstream = new FakeUpstream(false, false);
        SmtpRelayClient client = new SmtpRelayClient(new SmtpRelayConfig("proxy.test", "localhost",
                upstream.port(), TlsMode.REQUIRED, false, true), trustingTestCert);
        assertThatThrownBy(() -> client.checkTls(java.time.Duration.ofSeconds(5)))
                .isInstanceOf(IOException.class).hasMessageContaining("STARTTLS required");
    }

    @Test
    void plainRelayReportsNoTls() throws Exception {
        upstream = new FakeUpstream(false, false);
        assertThat(relayInfo(TlsMode.OPPORTUNISTIC)).isNull();
        assertThat(TlsInfo.classOf(null)).isEqualTo(TlsInfo.KexClass.NONE);
    }

    @Test
    void opportunisticRejectsUntrustedCertificate() throws Exception {
        upstream = new FakeUpstream(true, false);
        // Once TLS is negotiated the certificate is verified; no silent fallback to plain text.
        assertThatThrownBy(() -> relay(TlsMode.OPPORTUNISTIC, null)).isInstanceOf(IOException.class);
        assertThat(upstream.result()).isEqualTo(Delivery.NONE);
    }

    @Test
    void opportunisticRejectsHostnameMismatch() throws Exception {
        upstream = new FakeUpstream(true, false);
        SmtpRelayClient client = new SmtpRelayClient(
                new SmtpRelayConfig("proxy.test", "127.0.0.1", upstream.port(), TlsMode.OPPORTUNISTIC),
                trustingTestCert);
        assertThatThrownBy(() -> client.relay(envelope(), message())).isInstanceOf(IOException.class);
        assertThat(upstream.result()).isEqualTo(Delivery.NONE);
    }

    @Test
    void allowUnverifiedTlsAcceptsSelfSignedCertificate() throws Exception {
        upstream = new FakeUpstream(true, false);
        new SmtpRelayClient(new SmtpRelayConfig(
                "proxy.test", "localhost", upstream.port(), TlsMode.REQUIRED, true))
                .relay(envelope(), message());
        assertThat(upstream.result()).isEqualTo(Delivery.TLS);
    }

    @Test
    void opportunisticFallsBackToPlainWhenNotOffered() throws Exception {
        upstream = new FakeUpstream(false, false);
        relay(TlsMode.OPPORTUNISTIC, null);
        assertThat(upstream.result()).isEqualTo(Delivery.PLAIN);
    }

    @Test
    void noneNeverUpgrades() throws Exception {
        upstream = new FakeUpstream(true, false);
        relay(TlsMode.NONE, null);
        assertThat(upstream.result()).isEqualTo(Delivery.PLAIN);
    }

    @Test
    void requiredFailsWhenNotOffered() throws Exception {
        upstream = new FakeUpstream(false, false);
        assertThatThrownBy(() -> relay(TlsMode.REQUIRED, null))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("STARTTLS required");
        assertThat(upstream.result()).isEqualTo(Delivery.NONE);
    }

    @Test
    void requiredRejectsUntrustedCertificate() throws Exception {
        upstream = new FakeUpstream(true, false);
        // JVM default trust store does not contain the self-signed test cert.
        assertThatThrownBy(() -> relay(TlsMode.REQUIRED, null)).isInstanceOf(IOException.class);
        assertThat(upstream.result()).isEqualTo(Delivery.NONE);
    }

    @Test
    void requiredDeliversOverVerifiedTls() throws Exception {
        upstream = new FakeUpstream(true, false);
        relay(TlsMode.REQUIRED, trustingTestCert);
        assertThat(upstream.result()).isEqualTo(Delivery.TLS);
    }

    @Test
    void requiredRejectsHostnameMismatch() throws Exception {
        upstream = new FakeUpstream(true, false);
        // Cert is for "localhost"; connecting as 127.0.0.1 must fail hostname verification.
        SmtpRelayClient client = new SmtpRelayClient(
                new SmtpRelayConfig("proxy.test", "127.0.0.1", upstream.port(), TlsMode.REQUIRED),
                trustingTestCert);
        assertThatThrownBy(() -> client.relay(envelope(), message())).isInstanceOf(IOException.class);
        assertThat(upstream.result()).isEqualTo(Delivery.NONE);
    }

    @Test
    void abortsOnDataInjectedAfterStartTlsReply() throws Exception {
        upstream = new FakeUpstream(true, true);
        assertThatThrownBy(() -> relay(TlsMode.OPPORTUNISTIC, null))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("after 220 STARTTLS");
        assertThat(upstream.result()).isEqualTo(Delivery.NONE);
    }

    // -------------------------------------------------------------------------

    private void relay(TlsMode mode, TrustManager[] verifying) throws Exception {
        new SmtpRelayClient(
                new SmtpRelayConfig("proxy.test", "localhost", upstream.port(), mode), verifying)
                .relay(envelope(), message());
    }

    private TlsInfo relayInfo(TlsMode mode) throws Exception {
        TlsInfo info = new SmtpRelayClient(
                new SmtpRelayConfig("proxy.test", "localhost", upstream.port(), mode), trustingTestCert)
                .relay(envelope(), message());
        assertThat(upstream.result()).isIn(Delivery.TLS, Delivery.PLAIN);
        return info;
    }

    private Path message() throws IOException {
        Path f = tmp.resolve("msg.eml");
        Files.writeString(f, "Subject: hi\r\n\r\nbody\r\n");
        return f;
    }

    private static EmailEnvelope envelope() {
        return new EmailEnvelope("acme", MailDirection.INBOUND, "a@ext.test",
                List.of("b@acme.test"), "id-1", 20, Instant.now());
    }

    enum Delivery { NONE, PLAIN, TLS }

    /** One-connection scripted SMTP server; records whether DATA completed and over what. */
    private static final class FakeUpstream implements AutoCloseable {
        private final ServerSocket server = new ServerSocket(0);
        private final CompletableFuture<Delivery> result = new CompletableFuture<>();
        private final java.util.concurrent.atomic.AtomicReference<Certificate> peer =
                new java.util.concurrent.atomic.AtomicReference<>();

        /** The client certificate the relay presented, or {@code null}; call after {@link #result()}. */
        Certificate clientCertificate() { return peer.get(); }

        FakeUpstream(boolean offerStartTls, boolean injectAfterStartTls) throws IOException {
            this(offerStartTls, injectAfterStartTls, null);
        }

        /** {@code groups}: the key-exchange groups the upstream accepts; {@code null} = JDK default. */
        FakeUpstream(boolean offerStartTls, boolean injectAfterStartTls, String[] groups) throws IOException {
            this(offerStartTls, injectAfterStartTls, groups, null);
        }

        /** {@code protocols}: the TLS versions the upstream accepts; {@code null} = JDK default. */
        FakeUpstream(boolean offerStartTls, boolean injectAfterStartTls, String[] groups, String[] protocols)
                throws IOException {
            this(offerStartTls, injectAfterStartTls, groups, protocols, false);
        }

        /** {@code wantClientCert}: the handshake asks for (but doesn't require) a client certificate. */
        FakeUpstream(boolean offerStartTls, boolean injectAfterStartTls, String[] groups, String[] protocols,
                     boolean wantClientCert) throws IOException {
            Thread.ofVirtual().start(() -> {
                try (Socket s = server.accept()) {
                    result.complete(session(s, offerStartTls, injectAfterStartTls, groups, protocols,
                            wantClientCert, peer));
                } catch (Exception e) {
                    result.complete(Delivery.NONE);
                }
            });
        }

        int port() { return server.getLocalPort(); }

        Delivery result() throws Exception { return result.get(10, TimeUnit.SECONDS); }

        private static Delivery session(Socket plain, boolean offerStartTls, boolean inject, String[] groups,
                                        String[] protocols, boolean wantClientCert,
                                        java.util.concurrent.atomic.AtomicReference<Certificate> peer)
                throws IOException {
            Socket s = plain;
            boolean tls = false;
            BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream()));
            BufferedWriter out = new BufferedWriter(new OutputStreamWriter(s.getOutputStream()));
            write(out, "220 fake ESMTP");
            String line;
            while ((line = in.readLine()) != null) {
                String cmd = line.toUpperCase();
                if (cmd.startsWith("EHLO")) {
                    write(out, "250-fake");
                    if (offerStartTls && !tls) write(out, "250-STARTTLS");
                    write(out, "250 8BITMIME");
                } else if (cmd.equals("STARTTLS")) {
                    write(out, inject ? "220 go\r\n250 injected" : "220 go");
                    SSLSocket ssl = (SSLSocket) (wantClientCert ? serverAskingForClientCert : serverContext)
                            .getSocketFactory().createSocket(s, null, s.getPort(), true);
                    ssl.setUseClientMode(false);
                    if (wantClientCert) ssl.setWantClientAuth(true);
                    var params = ssl.getSSLParameters();
                    if (groups != null) params.setNamedGroups(groups);
                    if (protocols != null) params.setProtocols(protocols);
                    ssl.setSSLParameters(params);
                    ssl.startHandshake();
                    try {
                        peer.set(ssl.getSession().getPeerCertificates()[0]);
                    } catch (javax.net.ssl.SSLPeerUnverifiedException none) {
                        // no client certificate
                    }
                    s = ssl;
                    tls = true;
                    in = new BufferedReader(new InputStreamReader(s.getInputStream()));
                    out = new BufferedWriter(new OutputStreamWriter(s.getOutputStream()));
                } else if (cmd.startsWith("MAIL") || cmd.startsWith("RCPT")) {
                    write(out, "250 OK");
                } else if (cmd.equals("DATA")) {
                    write(out, "354 go");
                    while (!".".equals(in.readLine())) { /* consume body */ }
                    write(out, "250 queued");
                    return tls ? Delivery.TLS : Delivery.PLAIN;
                } else if (cmd.equals("QUIT")) {
                    write(out, "221 bye");
                    return Delivery.NONE;
                } else {
                    write(out, "500 ?");
                }
            }
            return Delivery.NONE;
        }

        private static void write(BufferedWriter out, String line) throws IOException {
            out.write(line);
            out.write("\r\n");
            out.flush();
        }

        @Override
        public void close() throws IOException { server.close(); }
    }
}
