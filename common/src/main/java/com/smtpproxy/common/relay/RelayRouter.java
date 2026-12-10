package com.smtpproxy.common.relay;

import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.MailDirection;

/**
 * Chooses the upstream for one message from the tenant policy and the service's env relays.
 * Shared by the proxy (live delivery) and quarantine-service (release), so a released message
 * goes exactly where it would have gone had it not been held.
 *
 * <p>The most specific setting wins, and the policy wins over env at the same level:
 * <ul>
 *   <li><b>Inbound:</b> policy {@code relay} → env inbound</li>
 *   <li><b>Outbound:</b> policy {@code outboundRelay} → env outbound → policy {@code relay}
 *       → env inbound</li>
 * </ul>
 * An env outbound relay beats the policy's generic {@code relay}, which normally names the
 * customer's own MTA: outbound mail must not be looped back there just because the policy
 * lists only one relay.
 */
public final class RelayRouter {

    private RelayRouter() {}

    /**
     * @param policy      tenant policy, or {@code null}
     * @param hostname    EHLO name for policy-defined relays
     * @param envInbound  the env inbound relay (always set)
     * @param envOutbound the env outbound relay, or {@code null} when none is configured
     */
    public static SmtpRelayClient choose(CustomerPolicy policy, MailDirection direction, String hostname,
                                         SmtpRelayClient envInbound, SmtpRelayClient envOutbound) {
        CustomerPolicy.RelayConfig policyRelay = policy != null ? policy.relay() : null;
        if (direction == MailDirection.OUTBOUND) {
            CustomerPolicy.RelayConfig policyOutbound = policy != null ? policy.outboundRelay() : null;
            if (policyOutbound != null) return fromPolicy(policyOutbound, hostname);
            if (envOutbound != null) return envOutbound;
        }
        return policyRelay != null ? fromPolicy(policyRelay, hostname) : envInbound;
    }

    /** A client for a policy relay block. Clients are stateless and cheap to build per message. */
    public static SmtpRelayClient fromPolicy(CustomerPolicy.RelayConfig r, String hostname) {
        SmtpRelayConfig.TlsMode tls = r.requireStartTls() ? SmtpRelayConfig.TlsMode.REQUIRED
                : r.useTls() ? SmtpRelayConfig.TlsMode.OPPORTUNISTIC
                : SmtpRelayConfig.TlsMode.NONE;
        return new SmtpRelayClient(new SmtpRelayConfig(
                hostname, r.upstreamHost(), r.upstreamPort(), tls, r.allowUnverifiedTls(),
                r.requirePqcKeyExchange()));
    }
}
