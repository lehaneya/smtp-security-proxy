package com.smtpproxy.common.relay;

import com.smtpproxy.common.relay.SmtpRelayConfig.TlsMode;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SmtpRelayConfigTest {

    @Test
    void parsesTlsModesInAnyCase() {
        assertThat(TlsMode.parse("none")).isEqualTo(TlsMode.NONE);
        assertThat(TlsMode.parse(" Opportunistic ")).isEqualTo(TlsMode.OPPORTUNISTIC);
        assertThat(TlsMode.parse("REQUIRED")).isEqualTo(TlsMode.REQUIRED);
    }

    @Test
    void unknownTlsModeFailsInsteadOfFallingBackToPlainText() {
        assertThatThrownBy(() -> TlsMode.parse("yes"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("NONE, OPPORTUNISTIC or REQUIRED");
        assertThatThrownBy(() -> TlsMode.parse(" ")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void certificateVerificationIsOnByDefault() {
        assertThat(new SmtpRelayConfig("h", "relay", 25, TlsMode.OPPORTUNISTIC).allowUnverifiedTls()).isFalse();
        assertThat(RelayRouter.fromPolicy(
                new com.smtpproxy.common.model.CustomerPolicy.RelayConfig("relay", 25, true, false), "h")
                .config().allowUnverifiedTls()).isFalse();
    }

    @Test
    void requirePqcCannotBeCombinedWithUnverifiedTls() {
        assertThatThrownBy(() -> new SmtpRelayConfig("h", "relay", 25, TlsMode.REQUIRED, true, true))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("allowUnverifiedTls");
        assertThatThrownBy(() -> new com.smtpproxy.common.model.CustomerPolicy.RelayConfig(
                "relay", 25, true, true, true, true))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("allowUnverifiedTls");
        assertThat(new SmtpRelayConfig("h", "relay", 25, TlsMode.NONE, false, true).tls())
                .isEqualTo(TlsMode.REQUIRED);
    }

    @Test
    void requirePqcNeedsTls13AndAHybridGroup() {
        assertThat(SmtpRelayClient.negotiatedPqc(
                new com.smtpproxy.common.tls.TlsInfo("TLSv1.3", "TLS_AES_128_GCM_SHA256", "X25519MLKEM768"))).isTrue();
        // TLS 1.3 with only hybrid groups offered: a group the parser couldn't read is still hybrid.
        assertThat(SmtpRelayClient.negotiatedPqc(
                new com.smtpproxy.common.tls.TlsInfo("TLSv1.3", "TLS_AES_128_GCM_SHA256", null))).isTrue();
        assertThat(SmtpRelayClient.negotiatedPqc(
                new com.smtpproxy.common.tls.TlsInfo("TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", null))).isFalse();
        assertThat(SmtpRelayClient.negotiatedPqc(
                new com.smtpproxy.common.tls.TlsInfo("TLSv1.3", "TLS_AES_128_GCM_SHA256", "x25519"))).isFalse();
        assertThat(SmtpRelayClient.negotiatedPqc(
                new com.smtpproxy.common.tls.TlsInfo("TLSv1.3", "TLS_AES_128_GCM_SHA256", "MLKEM768"))).isFalse();
    }
}
