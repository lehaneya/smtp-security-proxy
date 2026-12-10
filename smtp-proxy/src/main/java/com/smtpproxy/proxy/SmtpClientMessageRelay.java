package com.smtpproxy.proxy;

import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.relay.RelayRouter;
import com.smtpproxy.common.relay.SmtpRelayClient;
import com.smtpproxy.policy.MessageRelay;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.function.Supplier;

/**
 * Adapts {@link SmtpRelayClient} to the policy-engine {@link MessageRelay} interface so
 * the {@code policy-engine} module need not depend on smtp-proxy internals.
 *
 * <p>The upstream is chosen per message from the live tenant policy by {@link RelayRouter}
 * (shared with quarantine-service's release path), so a policy refresh changes where mail
 * goes without a restart. The most specific setting wins, and the policy wins over env vars
 * at the same level:
 * <ul>
 *   <li><b>Inbound:</b> policy {@code relay} → env {@code SMTP_RELAY_*}</li>
 *   <li><b>Outbound:</b> policy {@code outboundRelay} → env {@code SMTP_OUTBOUND_RELAY_*}
 *       → policy {@code relay} → env {@code SMTP_RELAY_*}</li>
 * </ul>
 * An explicit outbound env setting beats the policy's generic {@code relay}, which normally
 * names the customer's own MTA: outbound mail must not be looped back there just because the
 * policy only lists one relay.
 */
public class SmtpClientMessageRelay implements MessageRelay {

    private final Supplier<CustomerPolicy> policy;
    private final String hostname;
    private final SmtpRelayClient envInbound;
    private final SmtpRelayClient envOutbound;   // null when SMTP_OUTBOUND_RELAY_HOST is unset

    /** Env-only relay (no policy), same client for both directions. */
    public SmtpClientMessageRelay(SmtpRelayClient client) {
        this(() -> null, client.config().hostname(), client, null);
    }

    /**
     * @param policy      current tenant policy; may return {@code null}
     * @param hostname    EHLO name for policy-defined relays
     * @param envInbound  relay from {@code SMTP_RELAY_*}
     * @param envOutbound relay from {@code SMTP_OUTBOUND_RELAY_*}, or {@code null} if not set
     */
    public SmtpClientMessageRelay(Supplier<CustomerPolicy> policy, String hostname,
                                  SmtpRelayClient envInbound, SmtpRelayClient envOutbound) {
        this.policy = policy;
        this.hostname = hostname;
        this.envInbound = envInbound;
        this.envOutbound = envOutbound;
    }

    @Override
    public void relay(EmailEnvelope envelope, Path dataFile, List<String> extraHeaders) throws IOException {
        clientFor(envelope.direction()).relay(envelope, dataFile, extraHeaders);
    }

    SmtpRelayClient clientFor(MailDirection direction) {
        // Building a client per message means a refreshed policy takes effect on the next one.
        return RelayRouter.choose(policy.get(), direction, hostname, envInbound, envOutbound);
    }
}
