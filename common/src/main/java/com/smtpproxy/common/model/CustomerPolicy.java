package com.smtpproxy.common.model;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * Per-customer policy loaded from YAML. Deserialized by policy-engine module.
 * Stored here in common so smtp-proxy can reference it without depending on policy-engine.
 */
public record CustomerPolicy(
        String customerId,
        int version,
        Instant updatedAt,
        ScanningConfig scanning,
        List<PolicyRule> rules,
        RelayConfig relay,
        RelayConfig outboundRelay,       // optional — when null, all mail uses relay
        QuarantineConfig quarantine,
        WebhookConfig webhook,           // optional — customer-level webhook for webhookAlert rules
        DomainsConfig domains,           // optional — accepted recipient / allowed sender domains
        LimitsConfig limits,             // optional — per-tenant limits, capped by operator env
        TlsConfig tls                    // optional — transport security requirements
) {
    public CustomerPolicy {
        rules = copyOrEmpty(rules);
    }

    /** A policy without a {@code tls} block. */
    public CustomerPolicy(String customerId, int version, Instant updatedAt, ScanningConfig scanning,
                          List<PolicyRule> rules, RelayConfig relay, RelayConfig outboundRelay,
                          QuarantineConfig quarantine, WebhookConfig webhook, DomainsConfig domains,
                          LimitsConfig limits) {
        this(customerId, version, updatedAt, scanning, rules, relay, outboundRelay, quarantine,
                webhook, domains, limits, null);
    }

    /** Whether inbound mail (port 25) must arrive over TLS for this tenant. */
    public boolean requiresInboundTls() {
        return tls != null && tls.requireInbound();
    }

    /**
     * Transport security for the tenant. {@code requireInbound} answers {@code 530 5.7.0} to
     * MAIL FROM on port 25 until the sender has issued STARTTLS. It is off by default because
     * RFC 3207 forbids a publicly referenced MX from requiring TLS of every sender; turn it on
     * only when all of the tenant's senders are known to support it.
     */
    public record TlsConfig(boolean requireInbound) {}

    /**
     * Immutable copy of a list read from YAML/JSON. A missing list ({@code null}) becomes empty
     * and blank entries (a bare {@code -}) are dropped, so an omitted optional list never stops a
     * policy from loading.
     */
    static <T> List<T> copyOrEmpty(List<T> list) {
        return list == null ? List.of() : list.stream().filter(Objects::nonNull).toList();
    }

    public record ScanningConfig(
            EngineConfig clamav,
            PresidioConfig presidio,
            EngineConfig opennlp,
            TikaConfig tika
    ) {}

    public record EngineConfig(boolean enabled, java.time.Duration timeout) {}

    public record PresidioConfig(
            boolean enabled,
            List<String> entities,
            double confidenceThreshold,
            java.time.Duration timeout
    ) {
        /** {@code entities} may be omitted; empty means no entity filter. */
        public PresidioConfig {
            entities = copyOrEmpty(entities);
        }
    }

    public record TikaConfig(
            boolean enabled,
            long maxAttachmentBytes,
            List<String> blockedMimeTypes
    ) {
        /** {@code blockedMimeTypes} may be omitted; empty means Tika's built-in blocklist. */
        public TikaConfig {
            blockedMimeTypes = copyOrEmpty(blockedMimeTypes);
        }
    }

    /**
     * Upstream MTA for one direction. {@code upstreamPort} may be omitted (defaults to 25).
     * {@code useTls} uses STARTTLS when offered; {@code requireStartTls} makes it mandatory and
     * implies {@code useTls}. Either way the upstream certificate is verified once TLS is up,
     * unless {@code allowUnverifiedTls} is set (lab smarthosts with self-signed certificates
     * only). {@code requirePqcKeyExchange} implies {@code requireStartTls} and offers only
     * hybrid post-quantum key-exchange groups over TLS 1.3: an upstream without them gets no
     * mail (451, retried by the sender). It can't be combined with {@code allowUnverifiedTls}:
     * without a checked certificate an active man in the middle runs its own post-quantum
     * exchange, so the requirement would promise more than it gives. An invalid block fails the
     * policy load, so a refresh keeps the last good policy instead of breaking delivery.
     */
    public record RelayConfig(
            String upstreamHost,
            int upstreamPort,
            boolean useTls,
            boolean requireStartTls,
            boolean allowUnverifiedTls,
            boolean requirePqcKeyExchange
    ) {
        public static final int DEFAULT_PORT = 25;

        /** A relay without a post-quantum requirement. */
        public RelayConfig(String upstreamHost, int upstreamPort, boolean useTls, boolean requireStartTls,
                           boolean allowUnverifiedTls) {
            this(upstreamHost, upstreamPort, useTls, requireStartTls, allowUnverifiedTls, false);
        }

        /** A relay with certificate verification on. */
        public RelayConfig(String upstreamHost, int upstreamPort, boolean useTls, boolean requireStartTls) {
            this(upstreamHost, upstreamPort, useTls, requireStartTls, false);
        }

        public RelayConfig {
            if (upstreamHost == null || upstreamHost.isBlank()) {
                throw new IllegalArgumentException("relay upstreamHost must not be blank");
            }
            upstreamHost = upstreamHost.trim();
            if (upstreamPort == 0) upstreamPort = DEFAULT_PORT;
            if (upstreamPort < 0 || upstreamPort > 65535) {
                throw new IllegalArgumentException("relay upstreamPort out of range: " + upstreamPort);
            }
            if (requirePqcKeyExchange && allowUnverifiedTls) {
                throw new IllegalArgumentException(
                        "relay requirePqcKeyExchange cannot be combined with allowUnverifiedTls");
            }
        }
    }

    /**
     * {@code retentionDays} {@code 0} (or omitted) uses the quarantine service's default.
     * {@code adminNotificationEmail}, when set, gets a short notice for every quarantined
     * message. Both are checked on load, so a bad value fails the policy instead of being
     * ignored.
     */
    public record QuarantineConfig(int retentionDays, String adminNotificationEmail) {
        /** Upper bound on retention: ten years. Guards against overflow and typos. */
        public static final int MAX_RETENTION_DAYS = 3650;

        public QuarantineConfig {
            if (retentionDays < 0 || retentionDays > MAX_RETENTION_DAYS) {
                throw new IllegalArgumentException("quarantine retentionDays must be 0.."
                        + MAX_RETENTION_DAYS + ": " + retentionDays);
            }
            if (adminNotificationEmail != null) {
                adminNotificationEmail = adminNotificationEmail.trim();
                if (adminNotificationEmail.isEmpty()) {
                    adminNotificationEmail = null;
                } else if (!isPlainAddress(adminNotificationEmail)) {
                    throw new IllegalArgumentException(
                            "quarantine adminNotificationEmail is not a valid address");
                }
            }
        }

        /** {@code local@domain} with no whitespace, control characters or angle brackets. */
        static boolean isPlainAddress(String address) {
            int at = address.lastIndexOf('@');
            if (at <= 0 || at == address.length() - 1 || address.length() > 254) return false;
            for (int i = 0; i < address.length(); i++) {
                char c = address.charAt(i);
                if (c <= 0x20 || c == 0x7f || c == '<' || c == '>' || c == '%') return false;
            }
            return true;
        }
    }

    /**
     * Customer-level webhook. Rules with {@code webhookAlert: true} (or action
     * {@code WEBHOOK_ALERT}) POST to {@code url} unless the rule sets its own
     * {@code webhookUrl}. When {@code secret} is set, every payload is signed with
     * HMAC-SHA256 (see {@code WebhookNotifier}).
     */
    public record WebhookConfig(String url, String secret) {
        public WebhookConfig {
            if (url != null && url.isBlank()) url = null;
            if (url != null) {
                url = url.trim();
                if (!url.startsWith("https://") && !url.startsWith("http://")) {
                    throw new IllegalArgumentException("webhook url must be http(s): " + url);
                }
            }
            if (secret != null && secret.isEmpty()) secret = null;
        }

        /** Keeps the secret out of logs. */
        @Override
        public String toString() {
            return "WebhookConfig[url=" + url + ", secret=" + (secret != null ? "<set>" : "<none>") + "]";
        }
    }

    /**
     * Domains this tenant handles. Entries are lower-cased; {@code *.example.com} matches any
     * subdomain of {@code example.com} (not {@code example.com} itself).
     * <ul>
     *   <li>{@code inbound}: recipient domains accepted on the SMTP port (25). A {@code RCPT TO}
     *       outside the list gets {@code 550 5.7.1}, so the proxy can't be used to relay mail for
     *       other domains toward the upstream. Empty or omitted accepts any recipient.</li>
     *   <li>{@code outbound}: sender domains allowed on the submission port. A {@code MAIL FROM}
     *       outside the list gets {@code 550 5.7.1}. The null sender {@code <>} (bounces) is always
     *       allowed. Empty or omitted allows any sender.</li>
     * </ul>
     */
    public record DomainsConfig(List<String> inbound, List<String> outbound) {
        public DomainsConfig {
            inbound = normalizeDomains(inbound, "inbound");
            outbound = normalizeDomains(outbound, "outbound");
        }

        /** Whether a recipient address is accepted on port 25. */
        public boolean acceptsRecipient(String address) {
            return inbound.isEmpty() || matches(inbound, domainOf(address));
        }

        /** Whether a sender address is allowed on the submission port. */
        public boolean allowsSender(String address) {
            if (address == null || address.isEmpty()) return true;   // null reverse-path
            return outbound.isEmpty() || matches(outbound, domainOf(address));
        }

        static boolean matches(List<String> domains, String domain) {
            if (domain == null || domain.isEmpty()) return false;
            for (String d : domains) {
                if (d.startsWith("*.")) {
                    if (domain.endsWith(d.substring(1)) && domain.length() > d.length() - 1) return true;
                } else if (d.equals(domain)) {
                    return true;
                }
            }
            return false;
        }

        /** Lower-cased domain part of {@code local@domain}, or {@code null} without one. */
        static String domainOf(String address) {
            if (address == null) return null;
            int at = address.lastIndexOf('@');
            if (at < 0 || at == address.length() - 1) return null;
            String domain = address.substring(at + 1).toLowerCase(java.util.Locale.ROOT);
            return domain.endsWith(".") ? domain.substring(0, domain.length() - 1) : domain;
        }

        private static final java.util.regex.Pattern DOMAIN = java.util.regex.Pattern.compile(
                "^(\\*\\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9-]{2,63}$");

        private static List<String> normalizeDomains(List<String> domains, String which) {
            List<String> out = new java.util.ArrayList<>();
            for (String d : copyOrEmpty(domains)) {
                String n = d.trim().toLowerCase(java.util.Locale.ROOT);
                if (n.isEmpty()) continue;
                if (!DOMAIN.matcher(n).matches()) {
                    throw new IllegalArgumentException("domains." + which + " entry is not a domain: " + d);
                }
                out.add(n);
            }
            return List.copyOf(out);
        }
    }

    /**
     * Per-tenant limits. Each can only tighten the operator's env setting, never loosen it.
     * {@code maxMessageBytes} {@code 0} (or omitted) means the operator's {@code SMTP_MAX_MESSAGE_BYTES}.
     */
    public record LimitsConfig(long maxMessageBytes) {
        public LimitsConfig {
            if (maxMessageBytes < 0) {
                throw new IllegalArgumentException("limits maxMessageBytes must not be negative");
            }
        }

        /** The effective limit given the operator's ceiling. */
        public long effectiveMaxMessageBytes(long ceiling) {
            return maxMessageBytes > 0 && maxMessageBytes < ceiling ? maxMessageBytes : ceiling;
        }
    }
}
