package com.smtpproxy.quarantine.release;

import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.relay.RelayRouter;
import com.smtpproxy.common.relay.SmtpRelayClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;

/**
 * Picks the upstream for a released message with the same rules as live delivery
 * ({@link RelayRouter}): the tenant policy's {@code relay} / {@code outboundRelay} (with its
 * TLS settings) first, then this service's {@code QUARANTINE_RELAY_*} /
 * {@code QUARANTINE_OUTBOUND_RELAY_*}.
 *
 * <ul>
 *   <li>No policy API configured: env relays only (single-tenant / dev).</li>
 *   <li>The API has no policy for the tenant (404): env relays, with a warning.</li>
 *   <li>The API fails or the policy doesn't parse: {@link IOException}. The caller keeps the
 *       message HELD rather than release it to a guessed host.</li>
 * </ul>
 */
public class ReleaseRelayResolver {

    private static final Logger log = LoggerFactory.getLogger(ReleaseRelayResolver.class);

    private final TenantPolicyClient policies;   // null: no policy API configured
    private final String hostname;
    private final SmtpRelayClient envInbound;
    private final SmtpRelayClient envOutbound;   // null: none configured

    public ReleaseRelayResolver(TenantPolicyClient policies, String hostname,
                                SmtpRelayClient envInbound, SmtpRelayClient envOutbound) {
        this.policies = policies;
        this.hostname = hostname;
        this.envInbound = envInbound;
        this.envOutbound = envOutbound;
    }

    public SmtpRelayClient resolve(String customerId, MailDirection direction) throws IOException {
        CustomerPolicy policy = null;
        if (policies != null) {
            switch (policies.fetch(customerId)) {
                case TenantPolicyClient.Lookup.Found f -> policy = f.policy();
                case TenantPolicyClient.Lookup.NotFound n ->
                        log.warn("[{}] No policy in the management API; releasing via QUARANTINE_RELAY_* settings",
                                customerId);
            }
        }
        SmtpRelayClient client = RelayRouter.choose(policy, direction, hostname, envInbound, envOutbound);
        log.info("[{}] Release {} via {}:{} tls={}", customerId, direction,
                client.config().relayHost(), client.config().relayPort(), client.config().tls());
        return client;
    }
}
