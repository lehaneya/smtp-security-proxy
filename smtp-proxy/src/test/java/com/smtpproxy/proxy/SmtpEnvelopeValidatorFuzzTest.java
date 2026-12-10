package com.smtpproxy.proxy;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import com.code_intelligence.jazzer.junit.FuzzTest;
import com.smtpproxy.common.exception.SmtpEnvelopeViolationException;

/**
 * Jazzer fuzz test for {@link SmtpEnvelopeValidator}.
 *
 * <p>Without the {@code JAZZER_FUZZ=1} environment variable, Jazzer runs this as a
 * regression test that replays the committed corpus under
 * {@code src/test/resources/com/smtpproxy/proxy/SmtpEnvelopeValidatorFuzzTestInputs/validateAddressNeverAcceptsInjection/}.
 * With {@code JAZZER_FUZZ=1} it mutates inputs and searches for:
 *
 * <ul>
 *   <li>Any input accepted by the validator that still contains CR, LF, or NUL
 *       (CVE-2025-59419 bypass).</li>
 *   <li>Any input accepted that contains a percent-encoded CR/LF/NUL sequence.</li>
 *   <li>Any unchecked exception escaping the validator.</li>
 * </ul>
 */
class SmtpEnvelopeValidatorFuzzTest {

    @FuzzTest
    void validateAddressNeverAcceptsInjection(FuzzedDataProvider data) {
        String raw = data.consumeRemainingAsString();
        String address;
        try {
            address = SmtpEnvelopeValidator.extractAddress(raw);
        } catch (RuntimeException e) {
            throw new AssertionError("extractAddress threw on input: " + debug(raw), e);
        }

        try {
            SmtpEnvelopeValidator.validateAddress(address);
        } catch (SmtpEnvelopeViolationException expected) {
            return;
        } catch (RuntimeException e) {
            throw new AssertionError("validateAddress threw unexpected exception on: " + debug(address), e);
        }

        for (int i = 0; i < address.length(); i++) {
            char c = address.charAt(i);
            if (c == '\r' || c == '\n' || c == '\u0000') {
                throw new AssertionError(
                        "Validator accepted address containing control char 0x"
                                + Integer.toHexString(c) + ": " + debug(address));
            }
        }

        String lower = address.toLowerCase();
        if (lower.contains("%0d") || lower.contains("%0a") || lower.contains("%00")) {
            throw new AssertionError(
                    "Validator accepted address containing percent-encoded CR/LF/NUL: "
                            + debug(address));
        }

        if (address.length() > 320) {
            throw new AssertionError("Validator accepted oversize address: length=" + address.length());
        }
    }

    private static String debug(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 4);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x20 || c == 0x7f) {
                sb.append("\\x").append(Integer.toHexString(c));
            } else {
                sb.append(c);
            }
        }
        sb.append('"');
        return sb.toString();
    }
}
