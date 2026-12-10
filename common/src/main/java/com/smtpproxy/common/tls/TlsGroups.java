package com.smtpproxy.common.tls;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

/**
 * The TLS key-exchange groups the SMTP listeners and the relay client offer, in order
 * ({@code SMTP_TLS_NAMED_GROUPS}, Phase 12b). The default puts the hybrid post-quantum group
 * first and keeps classical groups for peers that don't support it:
 * {@code X25519MLKEM768,x25519,secp256r1,secp384r1}.
 *
 * <p>Pinned explicitly so the order doesn't depend on a JDK's defaults. Groups the running JDK
 * doesn't support are dropped with a warning (X25519MLKEM768 needs JDK 25.0.5 or later); if
 * none is left, startup fails.
 */
public final class TlsGroups {

    public static final String ENV = "SMTP_TLS_NAMED_GROUPS";
    public static final String DEFAULT = "X25519MLKEM768,x25519,secp256r1,secp384r1";

    private static final Logger log = LoggerFactory.getLogger(TlsGroups.class);
    private static volatile String[] configured;

    private TlsGroups() {}

    /** The groups from {@code SMTP_TLS_NAMED_GROUPS} (or the default), resolved once. */
    public static String[] configured() {
        String[] g = configured;
        if (g == null) {
            String env = System.getenv(ENV);
            g = resolve(env == null || env.isBlank() ? DEFAULT : env, supported());
            configured = g;
            log.info("TLS key-exchange groups, in order: {}", String.join(",", g));
        }
        return g.clone();
    }

    /**
     * The configured groups that are hybrid post-quantum (ML-KEM plus ECDH), for hops that must
     * not fall back. Pure ML-KEM groups are left out: during the transition a hop that requires
     * post-quantum TLS must stay secure even if ML-KEM itself is broken. Throws if there are none
     * (e.g. {@code SMTP_TLS_NAMED_GROUPS} lists only classical groups).
     */
    public static String[] postQuantumOnly() {
        String[] pq = Arrays.stream(configured()).filter(NamedGroups::isHybridPostQuantum).toArray(String[]::new);
        if (pq.length == 0) {
            throw new IllegalStateException("A post-quantum key exchange is required, but "
                    + ENV + " lists no hybrid post-quantum group (e.g. X25519MLKEM768)");
        }
        return pq;
    }

    /** Sets the configured groups on {@code params} and returns it. */
    public static SSLParameters apply(SSLParameters params) {
        params.setNamedGroups(configured());
        return params;
    }

    /** Parses a comma-separated list, keeping only groups in {@code supported} (case-insensitive). */
    static String[] resolve(String csv, Set<String> supported) {
        List<String> out = new ArrayList<>();
        for (String raw : csv.split(",")) {
            String name = raw.trim();
            if (name.isEmpty()) continue;
            String match = supported.stream().filter(s -> s.equalsIgnoreCase(name)).findFirst().orElse(null);
            if (match == null) {
                log.warn("TLS group {} is not supported by this JDK ({}); skipping it",
                        name, System.getProperty("java.runtime.version"));
            } else if (!out.contains(match)) {
                if (NamedGroups.isPurePostQuantum(match)) {
                    log.warn("TLS group {} is ML-KEM without a classical share; prefer a hybrid such as"
                            + " X25519MLKEM768. Hops that require post-quantum TLS never offer it.", match);
                }
                out.add(match);
            }
        }
        if (out.isEmpty()) {
            throw new IllegalStateException(ENV + "=" + csv + " names no group this JDK supports: " + supported);
        }
        return out.toArray(String[]::new);
    }

    private static Set<String> supported() {
        try {
            String[] groups = SSLContext.getDefault().getSupportedSSLParameters().getNamedGroups();
            return groups == null ? Set.of() : Set.copyOf(Arrays.asList(groups));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("No default TLS context", e);
        }
    }
}
