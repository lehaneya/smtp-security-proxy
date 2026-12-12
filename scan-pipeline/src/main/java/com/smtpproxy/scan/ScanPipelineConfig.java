package com.smtpproxy.scan;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Duration;
import java.util.List;

/**
 * Configuration for the scan pipeline, resolved from environment variables.
 */
public record ScanPipelineConfig(
        // ClamAV
        String clamavHost,
        int clamavPort,
        int clamavTimeoutMs,
        boolean clamavTls,               // TLS to a terminator in front of clamd (CLAMAV_TLS)

        // Presidio
        String presidioAnalyzerUrl,

        // OpenNLP
        List<Path> openNlpModelPaths,

        // Orchestrator
        Duration engineTimeout,

        // AI inspection (Phase 10): shared ai-gateway, called with the tenant key
        String aiGatewayUrl,             // AI_GATEWAY_URL; empty: AI checks fail with the tenant's failMode
        String aiGatewayApiKey,          // AI_GATEWAY_API_KEY, else SMTP_POLICY_API_KEY (the tenant key)
        java.util.Set<String> aiTrustedAuthservIds   // AI_TRUSTED_AUTHSERV_IDS: whose Authentication-Results to trust
) {
    public static ScanPipelineConfig fromEnvironment() {
        return new ScanPipelineConfig(
                env("CLAMAV_HOST", "localhost"),
                intEnv("CLAMAV_PORT", 3310),
                intEnv("CLAMAV_TIMEOUT_MS", 30_000),
                "true".equalsIgnoreCase(env("CLAMAV_TLS", "false")),
                env("PRESIDIO_ANALYZER_URL", "http://localhost:5001"),
                parseModelPaths(env("OPENNLP_MODEL_PATHS", "")),
                Duration.ofSeconds(intEnv("SCAN_ENGINE_TIMEOUT_SECONDS", 30)),
                env("AI_GATEWAY_URL", ""),
                env("AI_GATEWAY_API_KEY", env("SMTP_POLICY_API_KEY", "")),
                csvSet(env("AI_TRUSTED_AUTHSERV_IDS", ""))
        );
    }

    private static String env(String key, String defaultValue) {
        String v = System.getenv(key);
        return (v != null && !v.isBlank()) ? v : defaultValue;
    }

    private static int intEnv(String key, int defaultValue) {
        try { return Integer.parseInt(System.getenv(key)); } catch (Exception e) { return defaultValue; }
    }

    /** Comma-separated, trimmed, lower-cased, blanks dropped. */
    static java.util.Set<String> csvSet(String csv) {
        return java.util.Arrays.stream(csv.split(",")).map(String::trim).filter(x -> !x.isEmpty())
                .map(x -> x.toLowerCase(java.util.Locale.ROOT)).collect(java.util.stream.Collectors.toUnmodifiableSet());
    }

    private static List<Path> parseModelPaths(String csv) {
        if (csv.isBlank()) return List.of();
        return List.of(csv.split(",")).stream()
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .map(Paths::get)
                .toList();
    }
}
