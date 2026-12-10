package com.smtpproxy.common.model;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.assertj.core.api.Assertions.assertThat;

class MailDirectionTest {

    @ParameterizedTest
    @CsvSource({
            "INBOUND, INBOUND, true",
            "INBOUND, OUTBOUND, false",
            "INBOUND, ANY, true",
            "OUTBOUND, INBOUND, false",
            "OUTBOUND, OUTBOUND, true",
            "OUTBOUND, ANY, true",
            "ANY, INBOUND, true",
            "ANY, OUTBOUND, true",
            "ANY, ANY, true"
    })
    void matchesCoversAllCombinations(MailDirection a, MailDirection b, boolean expected) {
        assertThat(a.matches(b)).isEqualTo(expected);
    }

    @Test
    void matchesIsSymmetric() {
        for (MailDirection a : MailDirection.values()) {
            for (MailDirection b : MailDirection.values()) {
                assertThat(a.matches(b))
                        .as("%s.matches(%s) should equal %s.matches(%s)", a, b, b, a)
                        .isEqualTo(b.matches(a));
            }
        }
    }
}
