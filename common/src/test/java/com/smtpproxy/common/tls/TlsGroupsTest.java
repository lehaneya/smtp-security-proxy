package com.smtpproxy.common.tls;

import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TlsGroupsTest {

    private static final Set<String> JDK = Set.of("X25519MLKEM768", "x25519", "secp256r1", "secp384r1");

    @Test
    void keepsOrderAndJdkSpelling() {
        assertThat(TlsGroups.resolve("x25519mlkem768, X25519 ,secp256r1", JDK))
                .containsExactly("X25519MLKEM768", "x25519", "secp256r1");
    }

    @Test
    void dropsUnsupportedAndDuplicateGroups() {
        assertThat(TlsGroups.resolve("SecP384r1MLKEM1024,x25519,x25519", JDK)).containsExactly("x25519");
    }

    @Test
    void failsWhenNothingIsLeft() {
        assertThatThrownBy(() -> TlsGroups.resolve("MLKEM1024", Set.of("x25519")))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void defaultPutsTheHybridGroupFirstOnThisJdk() {
        // The build runs on JDK 25.0.5+, which supports X25519MLKEM768.
        assertThat(TlsGroups.configured()[0]).isEqualTo("X25519MLKEM768");
    }

    @Test
    void tellsHybridFromPurePostQuantumGroups() {
        assertThat(NamedGroups.isHybridPostQuantum("X25519MLKEM768")).isTrue();
        assertThat(NamedGroups.isHybridPostQuantum("SecP384r1MLKEM1024")).isTrue();
        assertThat(NamedGroups.isHybridPostQuantum("MLKEM768")).isFalse();
        assertThat(NamedGroups.isPurePostQuantum("MLKEM1024")).isTrue();
        assertThat(NamedGroups.isPurePostQuantum("x25519")).isFalse();
        assertThat(NamedGroups.isPostQuantum("MLKEM768")).isTrue();
    }

    @Test
    void postQuantumOnlyOffersHybridGroups() {
        assertThat(TlsGroups.postQuantumOnly()).allMatch(NamedGroups::isHybridPostQuantum).isNotEmpty();
    }
}
