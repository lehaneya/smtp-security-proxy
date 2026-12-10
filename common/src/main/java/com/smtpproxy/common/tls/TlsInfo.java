package com.smtpproxy.common.tls;

/**
 * What one TLS connection negotiated, for logs, metrics and the audit trail (Phase 12c).
 *
 * @param protocol    e.g. {@code TLSv1.3}
 * @param cipherSuite e.g. {@code TLS_AES_256_GCM_SHA384}
 * @param namedGroup  key-exchange group name (e.g. {@code X25519MLKEM768}), or {@code null}
 *                    when it couldn't be read (TLS 1.2, or a ServerHello split over records)
 */
public record TlsInfo(String protocol, String cipherSuite, String namedGroup) {

    /** How the key exchange of a hop is classified for metrics and policy. */
    public enum KexClass {
        /** Hybrid or pure ML-KEM: resistant to harvest-now-decrypt-later. */
        PQC,
        /** Classical (EC)DHE only, or the group is unknown. */
        CLASSICAL,
        /** No TLS at all. */
        NONE;

        public String label() { return name().toLowerCase(java.util.Locale.ROOT); }
    }

    /** Whether the key exchange used ML-KEM (hybrid or pure). */
    public boolean pqc() {
        return NamedGroups.isPostQuantum(namedGroup);
    }

    public KexClass kexClass() {
        return pqc() ? KexClass.PQC : KexClass.CLASSICAL;
    }

    /** {@code NONE} for a plain-text hop ({@code info == null}). */
    public static KexClass classOf(TlsInfo info) {
        return info == null ? KexClass.NONE : info.kexClass();
    }

    /** Builds the info from a finished handshake and what the ServerHello sniffer found. */
    public static TlsInfo of(javax.net.ssl.SSLSession session, ServerHelloParser.Result hello) {
        String group = hello instanceof ServerHelloParser.Result.Found f ? NamedGroups.name(f.group()) : null;
        return new TlsInfo(session.getProtocol(), session.getCipherSuite(), group);
    }

    /** Compact form for log lines: {@code TLSv1.3/TLS_AES_128_GCM_SHA256/X25519MLKEM768}. */
    @Override
    public String toString() {
        return protocol + "/" + cipherSuite + "/" + (namedGroup != null ? namedGroup : "unknown-group");
    }
}
