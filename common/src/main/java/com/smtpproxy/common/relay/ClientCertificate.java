package com.smtpproxy.common.relay;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedKeyManager;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Principal;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The certificate the relay client presents when an upstream asks for one in the TLS handshake
 * (Phase 11). Exchange Online ties mail from an {@code OnPremises} inbound connector to a tenant
 * by this certificate's domain, and a {@code Partner} connector can be restricted to it.
 *
 * <p>Loaded from PEM files: the certificate chain (leaf first) and an unencrypted PKCS#8 private
 * key ({@code -----BEGIN PRIVATE KEY-----}), RSA, EC or Ed25519. cert-manager writes PKCS#8 with
 * {@code privateKey.encoding: PKCS8}; convert other keys with
 * {@code openssl pkcs8 -topk8 -nocrypt -in key.pem -out key-pkcs8.pem}.
 *
 * <p>The key manager offers this certificate to every server that asks, whatever CA names the
 * server lists: a provider's {@code CertificateRequest} often names CAs other than ours, and
 * the JDK's default key manager would then send no certificate at all.
 */
public final class ClientCertificate {

    private static final String ALIAS = "relay-client";
    private static final Pattern PKCS8 = Pattern.compile(
            "-----BEGIN PRIVATE KEY-----([A-Za-z0-9+/=\\s]+)-----END PRIVATE KEY-----");

    private final X509Certificate[] chain;
    private final PrivateKey key;

    private ClientCertificate(X509Certificate[] chain, PrivateKey key) {
        this.chain = chain;
        this.key = key;
    }

    /**
     * Loads and checks a certificate chain and its key.
     *
     * @throws IOException              a file can't be read
     * @throws GeneralSecurityException no certificate, a key that isn't PKCS#8, or a key that
     *                                  doesn't belong to the leaf certificate
     */
    public static ClientCertificate load(Path certPem, Path keyPem) throws IOException, GeneralSecurityException {
        X509Certificate[] chain = readChain(certPem);
        PrivateKey key = readKey(keyPem, chain[0].getPublicKey().getAlgorithm());
        checkPair(chain[0], key);
        return new ClientCertificate(chain, key);
    }

    /** For tests and callers that already hold the key material. */
    public static ClientCertificate of(X509Certificate[] chain, PrivateKey key) throws GeneralSecurityException {
        if (chain == null || chain.length == 0) throw new CertificateException("empty certificate chain");
        checkPair(chain[0], key);
        return new ClientCertificate(chain.clone(), key);
    }

    /**
     * Loads the certificate named by two settings, for startup code.
     *
     * @param certName the setting's name, for messages (an env var such as
     *                 {@code SMTP_RELAY_CLIENT_CERT_PATH})
     * @return {@code null} when both paths are blank
     * @throws IllegalStateException when only one path is set or the files don't load, so a
     *                               broken setting stops startup instead of relaying without it
     */
    public static ClientCertificate fromSettings(String certName, String certPath, String keyName, String keyPath) {
        boolean hasCert = certPath != null && !certPath.isBlank();
        boolean hasKey = keyPath != null && !keyPath.isBlank();
        if (!hasCert && !hasKey) return null;
        if (!hasCert || !hasKey) {
            throw new IllegalStateException(certName + " and " + keyName + " must be set together");
        }
        try {
            return load(Path.of(certPath.trim()), Path.of(keyPath.trim()));
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("Cannot load the relay client certificate from " + certName + "="
                    + certPath + ", " + keyName + "=" + keyPath + ": " + e.getMessage(), e);
        }
    }

    public X509Certificate leaf() {
        return chain[0];
    }

    /** Subject DN of the leaf, for logs. */
    public String subject() {
        return chain[0].getSubjectX500Principal().getName();
    }

    public boolean expired(Instant now) {
        return chain[0].getNotAfter().toInstant().isBefore(now);
    }

    /** A key manager that always offers this certificate for client authentication. */
    public X509ExtendedKeyManager keyManager() {
        return new AlwaysOffer();
    }

    private final class AlwaysOffer extends X509ExtendedKeyManager {
        private boolean usable(String[] keyTypes) {
            if (keyTypes == null) return true;
            String alg = key.getAlgorithm();
            for (String t : keyTypes) {
                // TLS 1.3 passes signature schemes' key types (RSA, RSASSA-PSS, EC, Ed25519).
                if (t.equalsIgnoreCase(alg) || (alg.equals("RSA") && t.equalsIgnoreCase("RSASSA-PSS"))
                        || (alg.equals("EC") && t.toUpperCase(java.util.Locale.ROOT).startsWith("EC"))) {
                    return true;
                }
            }
            return false;
        }

        @Override public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) {
            return usable(keyType) ? ALIAS : null;
        }

        @Override public String chooseEngineClientAlias(String[] keyType, Principal[] issuers, SSLEngine engine) {
            return usable(keyType) ? ALIAS : null;
        }

        @Override public String[] getClientAliases(String keyType, Principal[] issuers) {
            return usable(new String[]{keyType}) ? new String[]{ALIAS} : null;
        }

        @Override public X509Certificate[] getCertificateChain(String alias) {
            return ALIAS.equals(alias) ? chain.clone() : null;
        }

        @Override public PrivateKey getPrivateKey(String alias) {
            return ALIAS.equals(alias) ? key : null;
        }

        // Never used as a server identity.
        @Override public String[] getServerAliases(String keyType, Principal[] issuers) { return null; }
        @Override public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) { return null; }
    }

    private static X509Certificate[] readChain(Path pem) throws IOException, CertificateException {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        List<X509Certificate> out = new ArrayList<>();
        try (InputStream in = Files.newInputStream(pem)) {
            for (var c : cf.generateCertificates(in)) out.add((X509Certificate) c);
        }
        if (out.isEmpty()) throw new CertificateException("no certificate in " + pem);
        return out.toArray(X509Certificate[]::new);
    }

    private static PrivateKey readKey(Path pem, String algorithm) throws IOException, GeneralSecurityException {
        String text = Files.readString(pem, StandardCharsets.US_ASCII);
        Matcher m = PKCS8.matcher(text);
        if (!m.find()) {
            String hint = text.contains("ENCRYPTED PRIVATE KEY") ? "an encrypted key"
                    : text.contains("RSA PRIVATE KEY") ? "a PKCS#1 RSA key"
                    : text.contains("EC PRIVATE KEY") ? "a SEC1 EC key"
                    : "no PKCS#8 key";
            throw new GeneralSecurityException(pem + " holds " + hint + "; the relay needs an unencrypted"
                    + " PKCS#8 key (openssl pkcs8 -topk8 -nocrypt -in key.pem -out key-pkcs8.pem)");
        }
        byte[] der = Base64.getMimeDecoder().decode(m.group(1));
        return KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    /** Signs a nonce with the key and verifies it with the certificate: they must be a pair. */
    private static void checkPair(X509Certificate cert, PrivateKey key) throws GeneralSecurityException {
        String alg = switch (key.getAlgorithm()) {
            case "RSA" -> "SHA256withRSA";
            case "EC" -> "SHA256withECDSA";
            case "Ed25519", "EdDSA" -> "Ed25519";
            default -> throw new GeneralSecurityException("unsupported key type " + key.getAlgorithm());
        };
        byte[] nonce = new byte[32];
        new SecureRandom().nextBytes(nonce);
        Signature s = Signature.getInstance(alg);
        s.initSign(key);
        s.update(nonce);
        byte[] sig = s.sign();
        Signature v = Signature.getInstance(alg);
        v.initVerify(cert.getPublicKey());
        v.update(nonce);
        if (!v.verify(sig)) {
            throw new GeneralSecurityException("the private key does not belong to the certificate "
                    + cert.getSubjectX500Principal().getName());
        }
    }
}
