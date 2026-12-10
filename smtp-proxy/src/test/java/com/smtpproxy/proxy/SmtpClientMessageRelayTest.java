package com.smtpproxy.proxy;

import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.relay.SmtpRelayClient;
import com.smtpproxy.common.relay.SmtpRelayConfig;
import com.smtpproxy.common.relay.SmtpRelayConfig.TlsMode;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class SmtpClientMessageRelayTest {

    private static final SmtpRelayClient ENV_IN =
            new SmtpRelayClient(new SmtpRelayConfig("proxy.test", "env-in", 2526));
    private static final SmtpRelayClient ENV_OUT =
            new SmtpRelayClient(new SmtpRelayConfig("proxy.test", "env-out", 2527));

    private final AtomicReference<CustomerPolicy> policy = new AtomicReference<>();

    private SmtpRelayConfig resolve(SmtpRelayClient envOut, MailDirection d) {
        return new SmtpClientMessageRelay(policy::get, "proxy.test", ENV_IN, envOut)
                .clientFor(d).config();
    }

    @Test
    void noPolicyUsesEnv() {
        assertThat(resolve(ENV_OUT, MailDirection.INBOUND).relayHost()).isEqualTo("env-in");
        assertThat(resolve(ENV_OUT, MailDirection.OUTBOUND).relayHost()).isEqualTo("env-out");
        assertThat(resolve(null, MailDirection.OUTBOUND).relayHost()).isEqualTo("env-in");
    }

    @Test
    void policyWithoutRelayBlocksUsesEnv() {
        policy.set(policy(null, null));
        assertThat(resolve(ENV_OUT, MailDirection.INBOUND).relayHost()).isEqualTo("env-in");
        assertThat(resolve(ENV_OUT, MailDirection.OUTBOUND).relayHost()).isEqualTo("env-out");
    }

    @Test
    void policyRelayOverridesEnvInbound() {
        policy.set(policy(new CustomerPolicy.RelayConfig("mta.acme.test", 2025, true, false), null));
        SmtpRelayConfig in = resolve(ENV_OUT, MailDirection.INBOUND);
        assertThat(in.relayHost()).isEqualTo("mta.acme.test");
        assertThat(in.relayPort()).isEqualTo(2025);
        assertThat(in.tls()).isEqualTo(TlsMode.OPPORTUNISTIC);
        assertThat(in.hostname()).isEqualTo("proxy.test");
    }

    @Test
    void explicitEnvOutboundBeatsGenericPolicyRelay() {
        policy.set(policy(new CustomerPolicy.RelayConfig("mta.acme.test", 25, false, false), null));
        assertThat(resolve(ENV_OUT, MailDirection.OUTBOUND).relayHost()).isEqualTo("env-out");
        // ...but with no env smarthost, outbound falls back to the policy relay, not env inbound.
        assertThat(resolve(null, MailDirection.OUTBOUND).relayHost()).isEqualTo("mta.acme.test");
    }

    @Test
    void policyOutboundRelayWinsForOutboundOnly() {
        policy.set(policy(
                new CustomerPolicy.RelayConfig("mta.acme.test", 25, false, false),
                new CustomerPolicy.RelayConfig("smarthost.acme.test", 587, true, true)));
        SmtpRelayConfig out = resolve(ENV_OUT, MailDirection.OUTBOUND);
        assertThat(out.relayHost()).isEqualTo("smarthost.acme.test");
        assertThat(out.relayPort()).isEqualTo(587);
        assertThat(out.tls()).isEqualTo(TlsMode.REQUIRED);
        assertThat(resolve(ENV_OUT, MailDirection.INBOUND).relayHost()).isEqualTo("mta.acme.test");
    }

    @Test
    void policyRefreshTakesEffectOnNextMessage() {
        SmtpClientMessageRelay relay = new SmtpClientMessageRelay(policy::get, "proxy.test", ENV_IN, ENV_OUT);
        policy.set(policy(new CustomerPolicy.RelayConfig("old.test", 25, false, false), null));
        assertThat(relay.clientFor(MailDirection.INBOUND).config().relayHost()).isEqualTo("old.test");
        policy.set(policy(new CustomerPolicy.RelayConfig("new.test", 25, false, false), null));
        assertThat(relay.clientFor(MailDirection.INBOUND).config().relayHost()).isEqualTo("new.test");
    }

    @Test
    void tlsFlagsMapToModes() {
        policy.set(policy(new CustomerPolicy.RelayConfig("h", 25, false, false), null));
        assertThat(resolve(null, MailDirection.INBOUND).tls()).isEqualTo(TlsMode.NONE);
        // requireStartTls implies useTls
        policy.set(policy(new CustomerPolicy.RelayConfig("h", 25, false, true), null));
        assertThat(resolve(null, MailDirection.INBOUND).tls()).isEqualTo(TlsMode.REQUIRED);
    }

    private static CustomerPolicy policy(CustomerPolicy.RelayConfig relay,
                                         CustomerPolicy.RelayConfig outboundRelay) {
        return new CustomerPolicy("acme", 1, Instant.now(), null, List.of(),
                relay, outboundRelay, null, null, null, null);
    }
}
