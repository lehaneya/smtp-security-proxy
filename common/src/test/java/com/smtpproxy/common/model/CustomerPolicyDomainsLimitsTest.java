package com.smtpproxy.common.model;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CustomerPolicyDomainsLimitsTest {

    @Test
    void inboundMatchesExactDomainsCaseInsensitively() {
        var d = new CustomerPolicy.DomainsConfig(List.of("Acme.com", " acme.co.uk "), null);
        assertThat(d.inbound()).containsExactly("acme.com", "acme.co.uk");
        assertThat(d.acceptsRecipient("alice@ACME.com")).isTrue();
        assertThat(d.acceptsRecipient("bob@acme.co.uk")).isTrue();
        assertThat(d.acceptsRecipient("bob@acme.com.")).isTrue();   // trailing root dot
        assertThat(d.acceptsRecipient("eve@evil.com")).isFalse();
        assertThat(d.acceptsRecipient("eve@notacme.com")).isFalse();
        assertThat(d.acceptsRecipient("eve@mail.acme.com")).isFalse();  // no wildcard
        assertThat(d.acceptsRecipient("postmaster")).isFalse();        // no domain
    }

    @Test
    void wildcardMatchesSubdomainsButNotTheApex() {
        var d = new CustomerPolicy.DomainsConfig(List.of("*.acme.com"), null);
        assertThat(d.acceptsRecipient("a@mail.acme.com")).isTrue();
        assertThat(d.acceptsRecipient("a@x.y.acme.com")).isTrue();
        assertThat(d.acceptsRecipient("a@acme.com")).isFalse();
        assertThat(d.acceptsRecipient("a@evilacme.com")).isFalse();
    }

    @Test
    void emptyListsAcceptEverythingAndNullSenderIsAlwaysAllowed() {
        var none = new CustomerPolicy.DomainsConfig(null, null);
        assertThat(none.acceptsRecipient("a@anything.test")).isTrue();
        assertThat(none.allowsSender("a@anything.test")).isTrue();

        var out = new CustomerPolicy.DomainsConfig(null, List.of("acme.com"));
        assertThat(out.allowsSender("a@acme.com")).isTrue();
        assertThat(out.allowsSender("a@other.com")).isFalse();
        assertThat(out.allowsSender("")).isTrue();
        assertThat(out.allowsSender(null)).isTrue();
    }

    @Test
    void invalidDomainEntriesAreRejected() {
        assertThatThrownBy(() -> new CustomerPolicy.DomainsConfig(List.of("acme"), null))
                .hasMessageContaining("domains.inbound");
        assertThatThrownBy(() -> new CustomerPolicy.DomainsConfig(null, List.of("a@acme.com")))
                .hasMessageContaining("domains.outbound");
        assertThatThrownBy(() -> new CustomerPolicy.DomainsConfig(List.of("*"), null))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void limitsCanOnlyTightenTheCeiling() {
        long ceiling = 25_000_000L;
        assertThat(new CustomerPolicy.LimitsConfig(10_000_000L).effectiveMaxMessageBytes(ceiling)).isEqualTo(10_000_000L);
        assertThat(new CustomerPolicy.LimitsConfig(50_000_000L).effectiveMaxMessageBytes(ceiling)).isEqualTo(ceiling);
        assertThat(new CustomerPolicy.LimitsConfig(0).effectiveMaxMessageBytes(ceiling)).isEqualTo(ceiling);
        assertThatThrownBy(() -> new CustomerPolicy.LimitsConfig(-1)).hasMessageContaining("maxMessageBytes");
    }
}
