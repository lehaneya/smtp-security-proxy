package com.smtpproxy.common.relay;

import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.MailDirection;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class RelayRouterTest {

    private final SmtpRelayClient envIn = new SmtpRelayClient(new SmtpRelayConfig("h", "env-in", 25));
    private final SmtpRelayClient envOut = new SmtpRelayClient(new SmtpRelayConfig("h", "env-out", 587));

    @Test
    void inboundUsesPolicyRelayWithItsTlsMode() {
        var p = policy(new CustomerPolicy.RelayConfig("mta.acme.test", 2525, false, true), null);
        SmtpRelayClient c = RelayRouter.choose(p, MailDirection.INBOUND, "h", envIn, envOut);
        assertThat(c.config().relayHost()).isEqualTo("mta.acme.test");
        assertThat(c.config().relayPort()).isEqualTo(2525);
        assertThat(c.config().tls()).isEqualTo(SmtpRelayConfig.TlsMode.REQUIRED);
    }

    @Test
    void outboundPrefersPolicyOutboundThenEnvOutboundThenPolicyRelay() {
        var relay = new CustomerPolicy.RelayConfig("mta.acme.test", 25, true, false);
        var outbound = new CustomerPolicy.RelayConfig("smarthost.test", 587, false, false);

        assertThat(RelayRouter.choose(policy(relay, outbound), MailDirection.OUTBOUND, "h", envIn, envOut)
                .config().relayHost()).isEqualTo("smarthost.test");
        assertThat(RelayRouter.choose(policy(relay, null), MailDirection.OUTBOUND, "h", envIn, envOut))
                .isSameAs(envOut);
        var viaRelay = RelayRouter.choose(policy(relay, null), MailDirection.OUTBOUND, "h", envIn, null);
        assertThat(viaRelay.config().relayHost()).isEqualTo("mta.acme.test");
        assertThat(viaRelay.config().tls()).isEqualTo(SmtpRelayConfig.TlsMode.OPPORTUNISTIC);
    }

    @Test
    void noPolicyUsesEnv() {
        assertThat(RelayRouter.choose(null, MailDirection.INBOUND, "h", envIn, envOut)).isSameAs(envIn);
        assertThat(RelayRouter.choose(null, MailDirection.OUTBOUND, "h", envIn, envOut)).isSameAs(envOut);
        assertThat(RelayRouter.choose(null, MailDirection.OUTBOUND, "h", envIn, null)).isSameAs(envIn);
    }

    private static CustomerPolicy policy(CustomerPolicy.RelayConfig relay, CustomerPolicy.RelayConfig outbound) {
        return new CustomerPolicy("acme", 1, Instant.now(), null, List.of(), relay, outbound,
                null, null, null, null);
    }
}
