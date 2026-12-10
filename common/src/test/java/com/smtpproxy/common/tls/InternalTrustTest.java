package com.smtpproxy.common.tls;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.SSLContext;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class InternalTrustTest {

    @Test
    void trustsServerSignedByInternalCaWithHostnameCheck() throws Exception {
        Path ca = Path.of(getClass().getResource("/tls/ca.crt").toURI());
        SSLContext client = InternalTrust.contextTrusting(ca);
        try (var server = (javax.net.ssl.SSLServerSocket) TestTls.serverContext()
                .getServerSocketFactory().createServerSocket(0)) {
            Thread.ofVirtual().start(() -> {
                try (var s = (javax.net.ssl.SSLSocket) server.accept()) {
                    s.startHandshake();
                    s.getOutputStream().write('x');
                } catch (Exception ignored) {}
            });
            assertThat(handshake(client, "localhost", server.getLocalPort())).isTrue();
        }
        // The system trust store alone does not know the internal CA.
        try (var server = (javax.net.ssl.SSLServerSocket) TestTls.serverContext()
                .getServerSocketFactory().createServerSocket(0)) {
            Thread.ofVirtual().start(() -> {
                try (var s = (javax.net.ssl.SSLSocket) server.accept()) { s.startHandshake(); }
                catch (Exception ignored) {}
            });
            SSLContext systemOnly = SSLContext.getInstance("TLS");
            systemOnly.init(null, null, null);
            assertThat(handshake(systemOnly, "localhost", server.getLocalPort())).isFalse();
        }
    }

    private static boolean handshake(SSLContext ctx, String host, int port) {
        try (var s = (javax.net.ssl.SSLSocket) ctx.getSocketFactory().createSocket(host, port)) {
            var p = s.getSSLParameters();
            p.setEndpointIdentificationAlgorithm("HTTPS");
            s.setSSLParameters(p);
            s.startHandshake();
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    @Test
    void emptyFileIsRejected(@TempDir Path tmp) throws Exception {
        Path pem = tmp.resolve("ca.crt");
        Files.writeString(pem, "");
        assertThatThrownBy(() -> InternalTrust.contextTrusting(pem)).isInstanceOf(CertificateException.class);
    }

    @Test
    void missingFileIsRejected(@TempDir Path tmp) {
        assertThatThrownBy(() -> InternalTrust.contextTrusting(tmp.resolve("nope.crt")))
                .isInstanceOf(java.io.IOException.class);
    }
}
