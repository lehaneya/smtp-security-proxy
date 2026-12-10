package com.smtpproxy.proxy;

import com.smtpproxy.common.exception.SmtpEnvelopeViolationException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * CVE-2025-59419 mitigation tests. Verifies that malicious envelope parameters
 * are rejected before they can reach the relay.
 */
class SmtpEnvelopeValidatorTest {

    @ParameterizedTest(name = "rejects [{0}]")
    @ValueSource(strings = {
            "user@example.com\r\nBCC: attacker@evil.com",   // classic CRLF injection
            "user@example.com\nBCC: attacker@evil.com",     // LF only
            "user@example.com\rBCC: attacker@evil.com",     // CR only
            "user@example.com\u0000inject",                  // null byte
            "user@example.com%0dBCC:attacker@evil.com",     // percent-encoded CR
            "user@example.com%0aBCC:attacker@evil.com",     // percent-encoded LF
            "user@example.com%00inject",                     // percent-encoded NUL
            "user\u0001@example.com",                        // SOH control char
    })
    void shouldRejectMaliciousEnvelopeParams(String address) {
        assertThatThrownBy(() -> SmtpEnvelopeValidator.validateAddress(address))
                .isInstanceOf(SmtpEnvelopeViolationException.class);
    }

    @ParameterizedTest(name = "accepts [{0}]")
    @ValueSource(strings = {
            "user@example.com",
            "user+tag@example.co.uk",
            "USER@EXAMPLE.COM",
            "first.last@sub.domain.example.com",
            "user123@example.com",
    })
    void shouldAcceptValidAddresses(String address) {
        assertThatCode(() -> SmtpEnvelopeValidator.validateAddress(address))
                .doesNotThrowAnyException();
    }

    @Test
    void shouldRejectAddressExceedingMaxLength() {
        String tooLong = "a".repeat(321) + "@example.com";
        assertThatThrownBy(() -> SmtpEnvelopeValidator.validateAddress(tooLong))
                .isInstanceOf(SmtpEnvelopeViolationException.class);
    }

    @Test
    void shouldRejectNullAddress() {
        assertThatThrownBy(() -> SmtpEnvelopeValidator.validateAddress(null))
                .isInstanceOf(SmtpEnvelopeViolationException.class);
    }

    @Test
    void extractAddressStripsAngleBrackets() {
        assertThat(SmtpEnvelopeValidator.extractAddress("<user@example.com>"))
                .isEqualTo("user@example.com");
        assertThat(SmtpEnvelopeValidator.extractAddress("user@example.com"))
                .isEqualTo("user@example.com");
    }

    @Test
    void extractAddressDropsEsmtpParameters() {
        assertThat(SmtpEnvelopeValidator.extractAddress("<user@example.com> SIZE=1234 BODY=8BITMIME"))
                .isEqualTo("user@example.com");
        assertThat(SmtpEnvelopeValidator.extractAddress("user@example.com SIZE=1234"))
                .isEqualTo("user@example.com");
        assertThat(SmtpEnvelopeValidator.extractAddress("<>")).isEqualTo("");
        assertThat(SmtpEnvelopeValidator.extractAddress("<> SIZE=10")).isEqualTo("");
    }

    @Test
    void parametersAfterTheAddressAreStillCheckedForInjection() {
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                        SmtpEnvelopeValidator.validateParameters("<a@b.c> SIZE=1%0d%0aRCPT TO:<x@y>"))
                .isInstanceOf(com.smtpproxy.common.exception.SmtpEnvelopeViolationException.class);
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                        SmtpEnvelopeValidator.validateParameters("<a@b.c> X=\u0000"))
                .isInstanceOf(com.smtpproxy.common.exception.SmtpEnvelopeViolationException.class);
        SmtpEnvelopeValidator.validateParameters("<a@b.c> SIZE=1234 BODY=8BITMIME");   // fine
    }

    // Static import workaround — assertThat is from AssertJ
    private static <T> org.assertj.core.api.AbstractStringAssert<?> assertThat(String actual) {
        return org.assertj.core.api.Assertions.assertThat(actual);
    }
}
