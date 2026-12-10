package com.smtpproxy.proxy;

import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslProvider;
import io.netty.handler.ssl.util.SelfSignedCertificate;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.SSLException;
import java.io.File;
import java.security.cert.CertificateException;

/**
 * Builds Netty {@link SslContext} instances for the SMTP proxy.
 *
 * <p>Two modes:
 * <ul>
 *   <li><b>Self-signed (dev)</b>: generates an ephemeral RSA 2048-bit cert via
 *       Netty's {@link SelfSignedCertificate}. Suitable for local development only.</li>
 *   <li><b>PEM files (production)</b>: loads certificate chain and private key from
 *       PEM files on disk, typically mounted from a Kubernetes Secret provisioned
 *       by cert-manager.</li>
 * </ul>
 *
 * <p>The returned {@link SslContext} is thread-safe and should be shared across all
 * channels — Netty creates a per-connection {@code SslHandler} from it.
 */
final class TlsContextFactory {

    private static final Logger log = LoggerFactory.getLogger(TlsContextFactory.class);

    /**
     * Always the JDK's TLS engine. Netty would pick OpenSSL on its own if netty-tcnative were on
     * the class path, and that engine ignores {@code SSLParameters.setNamedGroups}: the pinned
     * key-exchange groups ({@code SMTP_TLS_NAMED_GROUPS}) would be dropped without an error.
     */
    static final SslProvider PROVIDER = SslProvider.JDK;

    private TlsContextFactory() {}

    /**
     * Creates a server-side {@link SslContext} based on the proxy configuration.
     *
     * @throws IllegalStateException if TLS is enabled but certs cannot be loaded/generated
     */
    static SslContext createServerContext(ProxyConfig config) {
        // Configured certificate paths always win: SMTP_TLS_SELF_SIGNED defaults to true for
        // dev, and must not silently replace a real certificate that was set without it.
        if (config.tlsCertPath() != null || config.tlsKeyPath() != null) {
            if (config.tlsSelfSignedDev()) {
                log.info("SMTP_TLS_CERT_PATH/KEY_PATH set: ignoring SMTP_TLS_SELF_SIGNED");
            }
            return createPemContext(config);
        }
        if (config.tlsSelfSignedDev()) {
            return createSelfSignedContext();
        }
        return createPemContext(config);
    }

    private static SslContext createSelfSignedContext() {
        try {
            SelfSignedCertificate ssc = new SelfSignedCertificate();
            log.warn("Using self-signed TLS certificate for development — do NOT use in production");
            return SslContextBuilder.forServer(ssc.certificate(), ssc.privateKey()).sslProvider(PROVIDER).build();
        } catch (CertificateException | SSLException e) {
            throw new IllegalStateException("Failed to generate self-signed certificate", e);
        }
    }

    private static SslContext createPemContext(ProxyConfig config) {
        if (config.tlsCertPath() == null || config.tlsKeyPath() == null) {
            throw new IllegalStateException(
                    "TLS enabled but SMTP_TLS_CERT_PATH and SMTP_TLS_KEY_PATH are not set. " +
                    "Set SMTP_TLS_SELF_SIGNED=true for development.");
        }
        File certFile = config.tlsCertPath().toFile();
        File keyFile = config.tlsKeyPath().toFile();
        if (!certFile.isFile()) {
            throw new IllegalStateException("TLS certificate not found: " + certFile);
        }
        if (!keyFile.isFile()) {
            throw new IllegalStateException("TLS private key not found: " + keyFile);
        }
        try {
            log.info("Loading TLS certificate from {} and key from {}", certFile, keyFile);
            return SslContextBuilder.forServer(certFile, keyFile).sslProvider(PROVIDER).build();
        } catch (SSLException e) {
            throw new IllegalStateException("Failed to load TLS certificate/key", e);
        }
    }
}
