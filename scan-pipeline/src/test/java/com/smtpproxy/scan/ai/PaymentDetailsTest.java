package com.smtpproxy.scan.ai;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PaymentDetailsTest {

    @Test
    void ibansNeedAValidChecksumAndKeepOnlyCountryAndLastFour() {
        assertThat(PaymentDetails.fingerprints("IBAN: GB82 WEST 1234 5698 7654 32")).containsExactly("IBAN:GB:5432");
        assertThat(PaymentDetails.fingerprints("DE89370400440532013000")).containsExactly("IBAN:DE:3000");
        // One digit off: the checksum fails, so it isn't an IBAN.
        assertThat(PaymentDetails.fingerprints("GB82 WEST 1234 5698 7654 33")).isEmpty();
    }

    @Test
    void accountRoutingAndSortCodes() {
        assertThat(PaymentDetails.fingerprints("""
                Account number: 0012 3456 789
                Routing number 021000021
                Sort code 20-00-00
                """)).containsExactly("ACCT:6789", "ROUTING:0021", "SORT:0000");
        assertThat(PaymentDetails.fingerprints("acct #12345678")).containsExactly("ACCT:5678");
    }

    @Test
    void ordinaryNumbersAreNotPaymentDetails() {
        assertThat(PaymentDetails.fingerprints("Invoice 4411 for 3 accounts, total $12,345.00, PO 99881234")).isEmpty();
        assertThat(PaymentDetails.fingerprints(null)).isEmpty();
    }

    @Test
    void atMostTen() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 15; i++) sb.append("account number 1000").append(1000 + i).append('\n');
        assertThat(PaymentDetails.fingerprints(sb.toString())).hasSize(PaymentDetails.MAX);
    }
}
