package com.smtpproxy.quarantine.config;

import com.smtpproxy.common.relay.ClientCertificate;
import com.smtpproxy.common.relay.SmtpRelayClient;
import com.smtpproxy.common.relay.SmtpRelayConfig;
import com.smtpproxy.common.relay.SmtpRelayConfig.TlsMode;
import com.smtpproxy.quarantine.release.ReleaseRelayResolver;
import com.smtpproxy.quarantine.release.TenantPolicyClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Release routing. With {@code quarantine.policy.api-url} set, each release reads the tenant's
 * policy and uses its relay blocks; the {@code quarantine.relay.*} settings are the fallback.
 */
@Configuration
public class RelayConfig {

    private static final Logger log = LoggerFactory.getLogger(RelayConfig.class);

    @Bean
    public ReleaseRelayResolver releaseRelayResolver(
            @Value("${quarantine.relay.hostname:quarantine-service}") String hostname,
            @Value("${quarantine.relay.host}") String host,
            @Value("${quarantine.relay.port:2525}") int port,
            @Value("${quarantine.relay.outbound.host:}") String outboundHost,
            @Value("${quarantine.relay.outbound.port:0}") int outboundPort,
            @Value("${quarantine.relay.tls-mode:OPPORTUNISTIC}") String tlsMode,
            @Value("${quarantine.relay.outbound.tls-mode:}") String outboundTlsMode,
            @Value("${quarantine.policy.api-url:}") String policyApiUrl,
            @Value("${quarantine.policy.api-key:}") String policyApiKey,
            @Value("${quarantine.relay.client-cert-path:}") String clientCertPath,
            @Value("${quarantine.relay.client-key-path:}") String clientKeyPath) {
        ClientCertificate cert = ClientCertificate.fromSettings(
                "QUARANTINE_RELAY_CLIENT_CERT_PATH", clientCertPath,
                "QUARANTINE_RELAY_CLIENT_KEY_PATH", clientKeyPath);
        SmtpRelayClient.useClientCertificate(cert);
        if (cert != null) {
            log.info("Release relay client certificate: {} (expires {})",
                    cert.subject(), cert.leaf().getNotAfter().toInstant());
        }
        TlsMode inTls = TlsMode.parse(tlsMode);
        TlsMode outTls = outboundTlsMode.isBlank() ? inTls : TlsMode.parse(outboundTlsMode);
        SmtpRelayClient envInbound = new SmtpRelayClient(new SmtpRelayConfig(hostname, host, port, inTls));
        SmtpRelayClient envOutbound = outboundHost.isBlank() ? null
                : new SmtpRelayClient(new SmtpRelayConfig(hostname, outboundHost,
                        outboundPort > 0 ? outboundPort : port, outTls));
        TenantPolicyClient policies = null;
        if (!policyApiUrl.isBlank()) {
            policies = new TenantPolicyClient(policyApiUrl, policyApiKey);
            log.info("Release routing: tenant policy from {}, fallback {}:{}", policyApiUrl, host, port);
        } else {
            log.warn("QUARANTINE_POLICY_API_URL is not set: every release goes to {}:{} and ignores "
                    + "the tenant's relay settings", host, port);
        }
        return new ReleaseRelayResolver(policies, hostname, envInbound, envOutbound);
    }
}
