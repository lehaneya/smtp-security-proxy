package com.smtpproxy.proxy;

import io.netty.handler.ssl.SslContext;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TlsContextFactoryTest {

    @Test
    void selfSignedContextCreatesValidSslContext() {
        ProxyConfig config = testConfig(true, null, null);
        SslContext ctx = TlsContextFactory.createServerContext(config);
        assertThat(ctx).isNotNull();
        assertThat(ctx.isServer()).isTrue();
    }

    @Test
    void listenersUseTheJdkEngineWithThePinnedGroups() {
        SslContext ctx = TlsContextFactory.createServerContext(testConfig(true, null, null));
        // OpenSSL would ignore SSLParameters.setNamedGroups and drop the post-quantum pinning.
        assertThat(ctx).isInstanceOf(io.netty.handler.ssl.JdkSslContext.class);
        String[] groups = TlsHandlers.serverHandler(ctx, io.netty.buffer.ByteBufAllocator.DEFAULT)
                .engine().getSSLParameters().getNamedGroups();
        assertThat(groups).containsExactly(com.smtpproxy.common.tls.TlsGroups.configured());
    }

    @Test
    void configuredCertPathsWinOverSelfSignedDefault(@TempDir Path tmpDir) throws Exception {
        var ssc = new io.netty.handler.ssl.util.SelfSignedCertificate("mail.test");
        try {
            ProxyConfig config = testConfig(true, ssc.certificate().toPath(), ssc.privateKey().toPath());
            assertThat(TlsContextFactory.createServerContext(config).isServer()).isTrue();
            // A missing file proves the PEM path was taken, not a generated certificate.
            ProxyConfig missing = testConfig(true, tmpDir.resolve("missing.pem"), ssc.privateKey().toPath());
            assertThatThrownBy(() -> TlsContextFactory.createServerContext(missing))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("certificate not found");
        } finally {
            ssc.delete();
        }
    }

    @Test
    void pemContextFailsWhenPathsAreNull() {
        ProxyConfig config = testConfig(false, null, null);
        assertThatThrownBy(() -> TlsContextFactory.createServerContext(config))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("SMTP_TLS_CERT_PATH");
    }

    @Test
    void pemContextFailsWhenCertFileMissing(@TempDir Path tmpDir) {
        Path missingCert = tmpDir.resolve("missing.pem");
        Path keyFile = tmpDir.resolve("key.pem");
        ProxyConfig config = testConfig(false, missingCert, keyFile);
        assertThatThrownBy(() -> TlsContextFactory.createServerContext(config))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("certificate not found");
    }

    @Test
    void pemContextFailsWhenKeyFileMissing(@TempDir Path tmpDir) throws Exception {
        Path certFile = tmpDir.resolve("cert.pem");
        Files.writeString(certFile, "dummy");
        Path missingKey = tmpDir.resolve("missing.pem");
        ProxyConfig config = testConfig(false, certFile, missingKey);
        assertThatThrownBy(() -> TlsContextFactory.createServerContext(config))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("private key not found");
    }

    private static ProxyConfig testConfig(boolean selfSigned, Path certPath, Path keyPath) {
        return new ProxyConfig(
                "localhost", 2525, 2587, "localhost", 2526, "", 0,
                26_214_400L, Path.of(System.getProperty("java.io.tmpdir")),
                "test", true, certPath, keyPath, selfSigned,
                null, "", 60L, Path.of(System.getProperty("java.io.tmpdir")), 0, "", "",
                java.util.Map.of(), "", ""
        );
    }
}
