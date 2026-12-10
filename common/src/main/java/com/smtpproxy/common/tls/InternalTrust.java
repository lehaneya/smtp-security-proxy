package com.smtpproxy.common.tls;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Stream;

/**
 * Makes the JVM's default TLS context trust the platform's internal CA as well as the system
 * CAs, so every client built on the defaults ({@code HttpClient}, {@code HttpsURLConnection},
 * Spring's {@code RestClient}, {@code SSLContext.getDefault()}) can reach the in-cluster HTTPS
 * services without per-client wiring.
 *
 * <p>Call {@link #installFromEnvironment()} first thing in {@code main}, before any client or
 * {@code SSLContext.getDefault()} is created. With {@code INTERNAL_CA_FILE} unset it does
 * nothing. The internal CA is added, never substituted: public endpoints (webhooks, relays,
 * OIDC issuers) still verify against the system trust store.
 */
public final class InternalTrust {

    public static final String ENV = "INTERNAL_CA_FILE";
    private static final Logger log = LoggerFactory.getLogger(InternalTrust.class);

    /** The trust managers installed as the JVM default, or {@code null} if none were. */
    private static volatile TrustManager[] installed;

    private InternalTrust() {}

    /**
     * The trust managers behind the JVM default context: the internal CA plus the system CAs
     * once {@link #installFromEnvironment()} has run, otherwise the system CAs alone. For a client
     * that must build its own context (to add a key manager) yet trust what the default trusts.
     */
    public static TrustManager[] trustManagers() throws GeneralSecurityException {
        TrustManager[] t = installed;
        return t != null ? t.clone() : new TrustManager[]{trustManager(null)};
    }

    /** Installs the internal CA from {@code INTERNAL_CA_FILE}, if set. Fails startup on a bad file. */
    public static void installFromEnvironment() {
        String path = System.getenv(ENV);
        if (path == null || path.isBlank()) return;
        try {
            TrustManager[] trust = trustManagersFor(Path.of(path.trim()));
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, trust, null);
            SSLContext.setDefault(ctx);
            installed = trust;
            javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(ctx.getSocketFactory());
            log.info("TLS: trusting the internal CA in {} in addition to the system CAs", path);
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("Cannot load " + ENV + "=" + path + ": " + e.getMessage(), e);
        }
    }

    /** A TLS context that trusts the system CAs plus every certificate in the PEM file. */
    public static SSLContext contextTrusting(Path caPem) throws IOException, GeneralSecurityException {
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, trustManagersFor(caPem), null);
        return ctx;
    }

    private static TrustManager[] trustManagersFor(Path caPem) throws IOException, GeneralSecurityException {
        List<X509Certificate> cas = readCertificates(caPem);
        if (cas.isEmpty()) throw new CertificateException("no certificate in " + caPem);

        KeyStore internal = KeyStore.getInstance(KeyStore.getDefaultType());
        internal.load(null, null);
        for (int i = 0; i < cas.size(); i++) internal.setCertificateEntry("internal-ca-" + i, cas.get(i));

        X509ExtendedTrustManager system = trustManager(null);
        X509ExtendedTrustManager own = trustManager(internal);
        return new TrustManager[]{new EitherTrustManager(own, system)};
    }

    static List<X509Certificate> readCertificates(Path pem) throws IOException, CertificateException {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        try (InputStream in = Files.newInputStream(pem)) {
            List<X509Certificate> out = new ArrayList<>();
            for (var c : cf.generateCertificates(in)) out.add((X509Certificate) c);
            return out;
        }
    }

    private static X509ExtendedTrustManager trustManager(KeyStore ks) throws GeneralSecurityException {
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ks);
        for (TrustManager tm : tmf.getTrustManagers()) {
            if (tm instanceof X509ExtendedTrustManager x) return x;
        }
        throw new GeneralSecurityException("no X509 trust manager");
    }

    /**
     * Accepts a server chain that either trust manager accepts; host-name checks stay with
     * each delegate (the extended methods receive the socket or engine).
     */
    private static final class EitherTrustManager extends X509ExtendedTrustManager {
        private final X509ExtendedTrustManager first;
        private final X509ExtendedTrustManager second;

        EitherTrustManager(X509ExtendedTrustManager first, X509ExtendedTrustManager second) {
            this.first = first;
            this.second = second;
        }

        @Override public void checkServerTrusted(X509Certificate[] chain, String authType, Socket s)
                throws CertificateException {
            try { first.checkServerTrusted(chain, authType, s); }
            catch (CertificateException e) { second.checkServerTrusted(chain, authType, s); }
        }

        @Override public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine e)
                throws CertificateException {
            try { first.checkServerTrusted(chain, authType, e); }
            catch (CertificateException ex) { second.checkServerTrusted(chain, authType, e); }
        }

        @Override public void checkServerTrusted(X509Certificate[] chain, String authType)
                throws CertificateException {
            try { first.checkServerTrusted(chain, authType); }
            catch (CertificateException e) { second.checkServerTrusted(chain, authType); }
        }

        @Override public void checkClientTrusted(X509Certificate[] chain, String authType, Socket s)
                throws CertificateException {
            try { first.checkClientTrusted(chain, authType, s); }
            catch (CertificateException e) { second.checkClientTrusted(chain, authType, s); }
        }

        @Override public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine e)
                throws CertificateException {
            try { first.checkClientTrusted(chain, authType, e); }
            catch (CertificateException ex) { second.checkClientTrusted(chain, authType, e); }
        }

        @Override public void checkClientTrusted(X509Certificate[] chain, String authType)
                throws CertificateException {
            try { first.checkClientTrusted(chain, authType); }
            catch (CertificateException e) { second.checkClientTrusted(chain, authType); }
        }

        @Override public X509Certificate[] getAcceptedIssuers() {
            return Stream.concat(Arrays.stream(first.getAcceptedIssuers()),
                    Arrays.stream(second.getAcceptedIssuers())).toArray(X509Certificate[]::new);
        }
    }
}
