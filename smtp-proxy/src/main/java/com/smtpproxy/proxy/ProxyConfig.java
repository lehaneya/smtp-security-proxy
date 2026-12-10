package com.smtpproxy.proxy;

import com.smtpproxy.common.relay.SmtpRelayConfig.TlsMode;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;

/**
 * Proxy runtime configuration resolved from environment variables at startup.
 * All fields are immutable after construction.
 */
public record ProxyConfig(
        String hostname,
        int smtpPort,
        int submissionPort,
        String relayHost,
        int relayPort,
        String outboundRelayHost,        // separate relay for outbound mail — empty/null means use relayHost
        int outboundRelayPort,           // separate relay port for outbound mail — 0 means use relayPort
        long maxMessageBytes,
        Path tempDir,
        String customerId,
        boolean tlsEnabled,
        Path tlsCertPath,
        Path tlsKeyPath,
        boolean tlsSelfSignedDev,
        Path policyFile,
        String policyApiUrl,
        long policyRefreshSeconds,
        Path quarantineDir,
        int metricsPort,
        String quarantineApiUrl,
        String quarantineApiKey,
        /** Credentials allowed to authenticate on the submission port. Empty = no auth required. */
        Map<String, String> authCredentials,
        /** Sent as X-API-Key when fetching the policy from the management API. Empty = none. */
        String policyApiKey,
        /** Sender of quarantine admin notices. Empty = postmaster@{hostname}. */
        String notificationFrom,
        /**
         * Allow the local-disk {@code InMemoryQuarantineStore} when no quarantine API URL is set.
         * Dev only: without it the proxy refuses to start with a policy but no quarantine-service.
         */
        boolean quarantineAllowLocal,
        /** STARTTLS towards {@link #relayHost} ({@code SMTP_RELAY_TLS_MODE}). */
        TlsMode relayTlsMode,
        /** STARTTLS towards {@link #outboundRelayHost} ({@code SMTP_OUTBOUND_RELAY_TLS_MODE}). */
        TlsMode outboundRelayTlsMode
) {
    public ProxyConfig {
        if (relayTlsMode == null) relayTlsMode = TlsMode.NONE;
        if (outboundRelayTlsMode == null) outboundRelayTlsMode = relayTlsMode;
    }

    /** Constructor without the relay TLS modes, which default to {@code NONE} (tests). */
    public ProxyConfig(String hostname, int smtpPort, int submissionPort, String relayHost,
                       int relayPort, String outboundRelayHost, int outboundRelayPort,
                       long maxMessageBytes, Path tempDir, String customerId, boolean tlsEnabled,
                       Path tlsCertPath, Path tlsKeyPath, boolean tlsSelfSignedDev, Path policyFile,
                       String policyApiUrl, long policyRefreshSeconds, Path quarantineDir,
                       int metricsPort, String quarantineApiUrl, String quarantineApiKey,
                       Map<String, String> authCredentials, String policyApiKey,
                       String notificationFrom, boolean quarantineAllowLocal) {
        this(hostname, smtpPort, submissionPort, relayHost, relayPort, outboundRelayHost,
                outboundRelayPort, maxMessageBytes, tempDir, customerId, tlsEnabled, tlsCertPath,
                tlsKeyPath, tlsSelfSignedDev, policyFile, policyApiUrl, policyRefreshSeconds,
                quarantineDir, metricsPort, quarantineApiUrl, quarantineApiKey, authCredentials,
                policyApiKey, notificationFrom, quarantineAllowLocal, TlsMode.NONE, TlsMode.NONE);
    }

    /** Constructor without {@link #quarantineAllowLocal}, which defaults to {@code false}. */
    public ProxyConfig(String hostname, int smtpPort, int submissionPort, String relayHost,
                       int relayPort, String outboundRelayHost, int outboundRelayPort,
                       long maxMessageBytes, Path tempDir, String customerId, boolean tlsEnabled,
                       Path tlsCertPath, Path tlsKeyPath, boolean tlsSelfSignedDev, Path policyFile,
                       String policyApiUrl, long policyRefreshSeconds, Path quarantineDir,
                       int metricsPort, String quarantineApiUrl, String quarantineApiKey,
                       Map<String, String> authCredentials, String policyApiKey,
                       String notificationFrom) {
        this(hostname, smtpPort, submissionPort, relayHost, relayPort, outboundRelayHost,
                outboundRelayPort, maxMessageBytes, tempDir, customerId, tlsEnabled, tlsCertPath,
                tlsKeyPath, tlsSelfSignedDev, policyFile, policyApiUrl, policyRefreshSeconds,
                quarantineDir, metricsPort, quarantineApiUrl, quarantineApiKey, authCredentials,
                policyApiKey, notificationFrom, false);
    }

    /** {@link #notificationFrom}, or {@code postmaster@<hostname>} when unset. */
    public String effectiveNotificationFrom() {
        return notificationFrom != null && !notificationFrom.isBlank()
                ? notificationFrom.trim() : "postmaster@" + hostname;
    }

    /** Build config from environment variables with safe defaults for local development. */
    public static ProxyConfig fromEnvironment() {
        return new ProxyConfig(
                env("SMTP_HOSTNAME", "localhost"),
                intEnv("SMTP_PORT", 2525),            // 25 in production
                intEnv("SMTP_SUBMISSION_PORT", 2587),  // 587 in production
                env("SMTP_RELAY_HOST", "localhost"),
                intEnv("SMTP_RELAY_PORT", 2526),
                env("SMTP_OUTBOUND_RELAY_HOST", ""),
                intEnv("SMTP_OUTBOUND_RELAY_PORT", 0),
                longEnv("SMTP_MAX_MESSAGE_BYTES", 26_214_400L), // 25 MB
                Paths.get(env("SMTP_TEMP_DIR", System.getProperty("java.io.tmpdir"))),
                env("CUSTOMER_ID", "local-dev"),
                boolEnv("SMTP_TLS_ENABLED", true),
                pathEnvOrNull("SMTP_TLS_CERT_PATH"),
                pathEnvOrNull("SMTP_TLS_KEY_PATH"),
                boolEnv("SMTP_TLS_SELF_SIGNED", true),  // dev default: self-signed
                pathEnvOrNull("SMTP_POLICY_FILE"),
                env("SMTP_POLICY_API_URL", ""),
                longEnv("SMTP_POLICY_REFRESH_SECONDS", 60L),
                Paths.get(env("SMTP_QUARANTINE_DIR",
                        System.getProperty("java.io.tmpdir") + "/smtp-quarantine")),
                intEnv("SMTP_METRICS_PORT", 8080),
                env("SMTP_QUARANTINE_API_URL", ""),
                env("SMTP_QUARANTINE_API_KEY", ""),
                parseAuthCredentials(env("SMTP_AUTH_CREDENTIALS", "")),
                env("SMTP_POLICY_API_KEY", ""),
                env("SMTP_NOTIFICATION_FROM", ""),
                boolEnv("SMTP_QUARANTINE_ALLOW_LOCAL", false),
                TlsMode.parse(env("SMTP_RELAY_TLS_MODE", "OPPORTUNISTIC")),
                TlsMode.parse(env("SMTP_OUTBOUND_RELAY_TLS_MODE", env("SMTP_RELAY_TLS_MODE", "OPPORTUNISTIC")))
        );
    }

    private static String env(String key, String defaultValue) {
        String v = System.getenv(key);
        return (v != null && !v.isBlank()) ? v : defaultValue;
    }

    private static int intEnv(String key, int defaultValue) {
        try { return Integer.parseInt(System.getenv(key)); } catch (Exception e) { return defaultValue; }
    }

    private static long longEnv(String key, long defaultValue) {
        try { return Long.parseLong(System.getenv(key)); } catch (Exception e) { return defaultValue; }
    }

    private static boolean boolEnv(String key, boolean defaultValue) {
        String v = System.getenv(key);
        if (v == null || v.isBlank()) return defaultValue;
        return "true".equalsIgnoreCase(v) || "1".equals(v);
    }

    private static Path pathEnvOrNull(String key) {
        String v = System.getenv(key);
        return (v != null && !v.isBlank()) ? Paths.get(v) : null;
    }

    /**
     * Parses {@code SMTP_AUTH_CREDENTIALS} formatted as {@code user1:pass1,user2:pass2}.
     * Returns an immutable map; empty map when the env var is blank.
     */
    static Map<String, String> parseAuthCredentials(String raw) {
        if (raw == null || raw.isBlank()) return Map.of();
        Map<String, String> creds = new HashMap<>();
        for (String entry : raw.split(",")) {
            int colon = entry.indexOf(':');
            if (colon > 0) {
                creds.put(entry.substring(0, colon).trim(), entry.substring(colon + 1).trim());
            }
        }
        return Map.copyOf(creds);
    }
}
