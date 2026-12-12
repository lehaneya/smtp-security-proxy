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
            TikaConfig tika,
            AiConfig ai                      // optional — AI inspection (Phase 10); omitted means off
    ) {
        /** Scanning settings without AI inspection. */
        public ScanningConfig(EngineConfig clamav, PresidioConfig presidio, EngineConfig opennlp,
                              TikaConfig tika) {
            this(clamav, presidio, opennlp, tika, null);
        }
    }

    /**
     * AI content inspection through the shared ai-gateway (Phase 10). Off unless {@code enabled}
     * is set; even then a direction with no {@code checks} isn't sent to the gateway.
     * <ul>
     *   <li>{@code timeout}: per message; omitted means 8 s, never more than the operator's
     *       {@code SCAN_ENGINE_TIMEOUT_SECONDS}.</li>
     *   <li>{@code failMode}: what happens when the gateway errors or times out. {@code OPEN}
     *       (default) delivers the message with {@code X-SmtpProxy-AI: unscanned}; {@code CLOSED}
     *       treats it as suspicious content, so {@code SUSPICIOUS_CONTENT} rules apply.</li>
     *   <li>{@code checks}: the categories asked for, per direction; each must belong to it.</li>
     *   <li>{@code bec}: who the tenant's executives, vendors and finance contacts are (10g).</li>
     *   <li>{@code maxInputTokens}: optional cap on the email text sent; can only lower the
     *       gateway's {@code AI_MAX_INPUT_TOKENS}.</li>
     *   <li>{@code proprietaryTerms}, {@code forbiddenPhrases}, {@code brandVoice}, {@code facts},
     *       {@code approvedPricing}: what the outbound checks judge against (10c). Terms and phrases are
     *       also matched on the proxy and reported to the model as features.</li>
     *   <li>{@code senderHistory}: keep, in the management API, which external addresses and domains
     *       have exchanged delivered mail with the tenant and which payment details its known vendors
     *       have sent (last four characters only), and report first contact and changed vendor bank
     *       details to the model (#96). Off by default.</li>
     * </ul>
     * The context is capped at {@link #MAX_CONTEXT_CHARS} characters in total, as it is sent with
     * every message.
     */
    public record AiConfig(
            boolean enabled,
            java.time.Duration timeout,
            FailMode failMode,
            AiChecks checks,
            BecContext bec,
            Integer maxInputTokens,
            List<String> proprietaryTerms,   // internal names that must not leave (10c, PROPRIETARY_LEAK)
            List<String> forbiddenPhrases,   // wording the brand never uses (10c, OFF_BRAND)
            String brandVoice,               // short style guide (10c, TONE / OFF_BRAND)
            List<String> facts,              // published facts claims are checked against (10c, UNSUPPORTED_CLAIM)
            List<String> approvedPricing,    // prices and discounts sales may quote (10c, UNAPPROVED_PRICING)
            boolean senderHistory            // keep who-wrote-to-whom history for the BEC checks (#96)
    ) {
        public static final int MAX_CONTEXT_CHARS = 8192;
        /** Entries per list, and characters per entry. */
        public static final int MAX_ENTRIES = 100;
        public static final int MAX_ENTRY_CHARS = 300;
        public static final int MAX_BRAND_VOICE_CHARS = 1000;

        public AiConfig {
            if (failMode == null) failMode = FailMode.OPEN;
            if (checks == null) checks = new AiChecks(null, null);
            if (bec == null) bec = new BecContext(null, null, null);
            if (timeout != null && timeout.isNegative()) {
                throw new IllegalArgumentException("scanning.ai timeout must not be negative");
            }
            if (maxInputTokens != null && maxInputTokens <= 0) {
                throw new IllegalArgumentException("scanning.ai maxInputTokens must be positive");
            }
            proprietaryTerms = textList(proprietaryTerms, "proprietaryTerms");
            forbiddenPhrases = textList(forbiddenPhrases, "forbiddenPhrases");
            facts = textList(facts, "facts");
            approvedPricing = textList(approvedPricing, "approvedPricing");
            if (brandVoice != null) {
                brandVoice = brandVoice.strip();
                if (brandVoice.isEmpty()) brandVoice = null;
                else if (brandVoice.length() > MAX_BRAND_VOICE_CHARS) {
                    throw new IllegalArgumentException("scanning.ai brandVoice is limited to "
                            + MAX_BRAND_VOICE_CHARS + " characters");
                }
            }
            int chars = bec.contextChars() + listChars(proprietaryTerms) + listChars(forbiddenPhrases)
                    + listChars(facts) + listChars(approvedPricing) + (brandVoice == null ? 0 : brandVoice.length());
            if (chars > MAX_CONTEXT_CHARS) {
                throw new IllegalArgumentException("scanning.ai context is " + chars
                        + " characters, over the cap of " + MAX_CONTEXT_CHARS);
            }
        }

        /** AI settings without sender history (10c). */
        public AiConfig(boolean enabled, java.time.Duration timeout, FailMode failMode, AiChecks checks,
                        BecContext bec, Integer maxInputTokens, List<String> proprietaryTerms,
                        List<String> forbiddenPhrases, String brandVoice, List<String> facts,
                        List<String> approvedPricing) {
            this(enabled, timeout, failMode, checks, bec, maxInputTokens, proprietaryTerms, forbiddenPhrases,
                    brandVoice, facts, approvedPricing, false);
        }

        /** AI settings with the BEC context only (10g). */
        public AiConfig(boolean enabled, java.time.Duration timeout, FailMode failMode, AiChecks checks,
                        BecContext bec, Integer maxInputTokens) {
            this(enabled, timeout, failMode, checks, bec, maxInputTokens, null, null, null, null, null, false);
        }

        private static List<String> textList(List<String> list, String which) {
            List<String> out = copyOrEmpty(list).stream().map(String::strip).filter(t -> !t.isEmpty())
                    .distinct().toList();
            if (out.size() > MAX_ENTRIES) {
                throw new IllegalArgumentException("scanning.ai." + which + " has more than " + MAX_ENTRIES + " entries");
            }
            for (String t : out) {
                if (t.length() > MAX_ENTRY_CHARS) {
                    throw new IllegalArgumentException("scanning.ai." + which + " entries are limited to "
                            + MAX_ENTRY_CHARS + " characters");
                }
            }
            return out;
        }

        private static int listChars(List<String> list) {
            int n = 0;
            for (String t : list) n += 3 + t.length();
            return n;
        }

        /** The categories enabled for mail of this direction; empty for {@code ANY} or null. */
        public List<com.smtpproxy.common.ai.AiCategory> checksFor(MailDirection direction) {
            if (direction == MailDirection.INBOUND) return checks.inbound();
            if (direction == MailDirection.OUTBOUND) return checks.outbound();
            return List.of();
        }

        public enum FailMode { OPEN, CLOSED }
    }

    /** AI categories to evaluate, per direction. A category of the other direction fails the load. */
    public record AiChecks(List<com.smtpproxy.common.ai.AiCategory> inbound,
                           List<com.smtpproxy.common.ai.AiCategory> outbound) {
        public AiChecks {
            inbound = checked(inbound, MailDirection.INBOUND);
            outbound = checked(outbound, MailDirection.OUTBOUND);
        }

        private static List<com.smtpproxy.common.ai.AiCategory> checked(
                List<com.smtpproxy.common.ai.AiCategory> list, MailDirection direction) {
            List<com.smtpproxy.common.ai.AiCategory> out = copyOrEmpty(list).stream().distinct().toList();
            for (var c : out) {
                if (c.direction() != direction) {
                    throw new IllegalArgumentException("scanning.ai.checks." + direction.name().toLowerCase(
                            java.util.Locale.ROOT) + " lists " + c + ", which is a " + c.direction() + " category");
                }
            }
            return out;
        }
    }

    /**
     * Business email compromise context (Phase 10g), sent to the model and used by the proxy's
     * deterministic pre-checks.
     * <ul>
     *   <li>{@code vips}: executives and others worth impersonating, with their legitimate addresses.</li>
     *   <li>{@code knownVendors}: vendor domains; lookalikes of them are flagged.</li>
     *   <li>{@code financeContacts}: addresses that may legitimately ask for payment or bank-detail changes.</li>
     * </ul>
     */
    public record BecContext(List<BecVip> vips, List<String> knownVendors, List<String> financeContacts) {
        public static final int MAX_VIPS = 50;
        public static final int MAX_VENDORS = 200;
        public static final int MAX_FINANCE_CONTACTS = 50;

        public BecContext {
            vips = copyOrEmpty(vips);
            if (vips.size() > MAX_VIPS) {
                throw new IllegalArgumentException("scanning.ai.bec.vips has more than " + MAX_VIPS + " entries");
            }
            knownVendors = DomainsConfig.normalizeDomains(knownVendors, "scanning.ai.bec.knownVendors");
            if (knownVendors.size() > MAX_VENDORS) {
                throw new IllegalArgumentException(
                        "scanning.ai.bec.knownVendors has more than " + MAX_VENDORS + " entries");
            }
            financeContacts = plainAddresses(financeContacts, "scanning.ai.bec.financeContacts");
            if (financeContacts.size() > MAX_FINANCE_CONTACTS) {
                throw new IllegalArgumentException("scanning.ai.bec.financeContacts has more than "
                        + MAX_FINANCE_CONTACTS + " entries");
            }
        }

        /** Approximate serialised size: every string plus a little per entry for the JSON around it. */
        int contextChars() {
            int n = 0;
            for (BecVip v : vips) {
                n += 40 + len(v.name()) + len(v.title());
                for (String a : v.addresses()) n += 3 + a.length();
            }
            for (String d : knownVendors) n += 3 + d.length();
            for (String a : financeContacts) n += 3 + a.length();
            return n;
        }

        private static int len(String s) {
            return s == null ? 0 : s.length();
        }
    }

    /** A person worth impersonating: display name, title, and the addresses they really use. */
    public record BecVip(String name, String title, List<String> addresses) {
        public static final int MAX_NAME = 100;

        public BecVip {
            if (name == null || name.isBlank()) {
                throw new IllegalArgumentException("scanning.ai.bec.vips entry needs a name");
            }
            name = name.strip();
            if (name.length() > MAX_NAME || (title != null && title.length() > MAX_NAME)) {
                throw new IllegalArgumentException("scanning.ai.bec.vips name and title are limited to "
                        + MAX_NAME + " characters");
            }
            if (title != null) {
                title = title.strip();
                if (title.isEmpty()) title = null;
            }
            addresses = plainAddresses(addresses, "scanning.ai.bec.vips.addresses");
        }
    }

    /** Lower-cased, trimmed, checked plain addresses. */
    static List<String> plainAddresses(List<String> list, String which) {
        List<String> out = new java.util.ArrayList<>();
        for (String a : copyOrEmpty(list)) {
            String n = a.trim().toLowerCase(java.util.Locale.ROOT);
            if (n.isEmpty()) continue;
            if (!QuarantineConfig.isPlainAddress(n)) {
                throw new IllegalArgumentException(which + " entry is not an address: " + a);
            }
            out.add(n);
        }
        return List.copyOf(out);
    }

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

        /**
         * Whether the address is in one of the tenant's own domains ({@code inbound} or
         * {@code outbound}). Unlike the accept checks, empty lists own nothing.
         */
        public boolean owns(String address) {
            String domain = domainOf(address);
            return matches(inbound, domain) || matches(outbound, domain);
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

        private static String qualified(String which) {
            return which.contains(".") ? which : "domains." + which;
        }

        static List<String> normalizeDomains(List<String> domains, String which) {
            List<String> out = new java.util.ArrayList<>();
            for (String d : copyOrEmpty(domains)) {
                String n = d.trim().toLowerCase(java.util.Locale.ROOT);
                if (n.isEmpty()) continue;
                if (!DOMAIN.matcher(n).matches()) {
                    throw new IllegalArgumentException(qualified(which) + " entry is not a domain: " + d);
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
