package com.smtpproxy.common.relay;

/**
 * Minimal configuration for {@link SmtpRelayClient}. Decoupled from any module-specific
 * config so both the smtp-proxy and the quarantine-service release worker can reuse the
 * same relay implementation.
 */
public record SmtpRelayConfig(String hostname, String relayHost, int relayPort, TlsMode tls,
                              boolean allowUnverifiedTls, boolean requirePqcKeyExchange) {

    /** How the relay client uses STARTTLS towards the upstream MTA. */
    public enum TlsMode {
        /** Plain SMTP; STARTTLS is never attempted. */
        NONE,
        /**
         * Use STARTTLS when the upstream offers it, otherwise send in plain text. When TLS is
         * negotiated the certificate is verified like {@link #REQUIRED} (chain and host name),
         * so a bad certificate fails the delivery instead of being accepted silently. An
         * attacker who strips STARTTLS from the EHLO reply still forces plain text; use
         * {@link #REQUIRED} where that matters.
         */
        OPPORTUNISTIC,
        /**
         * STARTTLS is mandatory and the upstream certificate must chain to the JVM trust store
         * and match {@code relayHost}. Delivery fails (and is retried by the sender) otherwise.
         */
        REQUIRED;

        /**
         * Parses an env or config value ({@code none}, {@code opportunistic}, {@code required},
         * any case). An unknown value throws, so a typo fails startup instead of silently
         * dropping to plain text.
         */
        public static TlsMode parse(String value) {
            if (value == null || value.isBlank()) {
                throw new IllegalArgumentException("relay TLS mode must not be blank");
            }
            try {
                return valueOf(value.trim().toUpperCase(java.util.Locale.ROOT));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("Unknown relay TLS mode '" + value
                        + "': use NONE, OPPORTUNISTIC or REQUIRED");
            }
        }
    }

    /**
     * {@code allowUnverifiedTls} turns off certificate checks for both TLS modes. It exists only
     * for lab smarthosts with self-signed certificates: TLS without verification does not stop
     * an active man in the middle, and the client logs a warning on every use.
     *
     * <p>{@code requirePqcKeyExchange} (Phase 12d) implies {@link TlsMode#REQUIRED} and offers
     * only hybrid post-quantum (ML-KEM + ECDH) groups over TLS 1.3, so the handshake fails, and
     * the delivery is deferred, when the upstream can't do a hybrid key exchange. It requires a
     * verified certificate: combining it with {@code allowUnverifiedTls} is rejected.
     */
    public SmtpRelayConfig {
        if (hostname == null || hostname.isBlank()) {
            throw new IllegalArgumentException("hostname must not be blank");
        }
        if (relayHost == null || relayHost.isBlank()) {
            throw new IllegalArgumentException("relayHost must not be blank");
        }
        if (relayPort <= 0 || relayPort > 65535) {
            throw new IllegalArgumentException("relayPort out of range: " + relayPort);
        }
        if (tls == null) tls = TlsMode.NONE;
        // A post-quantum key exchange needs TLS: the flag makes STARTTLS mandatory.
        if (requirePqcKeyExchange) tls = TlsMode.REQUIRED;
        // Unauthenticated, the hop would be post-quantum only up to an active man in the middle.
        if (requirePqcKeyExchange && allowUnverifiedTls) {
            throw new IllegalArgumentException("requirePqcKeyExchange cannot be combined with allowUnverifiedTls");
        }
    }

    /**
     * {@code allowUnverifiedTls} as above, without a post-quantum requirement.
     */
    public SmtpRelayConfig(String hostname, String relayHost, int relayPort, TlsMode tls,
                           boolean allowUnverifiedTls) {
        this(hostname, relayHost, relayPort, tls, allowUnverifiedTls, false);
    }

    /** Verified TLS in the given mode. */
    public SmtpRelayConfig(String hostname, String relayHost, int relayPort, TlsMode tls) {
        this(hostname, relayHost, relayPort, tls, false);
    }

    /** Plain SMTP relay, no STARTTLS. */
    public SmtpRelayConfig(String hostname, String relayHost, int relayPort) {
        this(hostname, relayHost, relayPort, TlsMode.NONE);
    }
}
