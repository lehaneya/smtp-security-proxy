package com.smtpproxy.proxy;

import com.smtpproxy.common.tls.TlsInfo;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ReceivedHeaderTest {

    private static final ZonedDateTime NOW = ZonedDateTime.of(2026, 12, 8, 10, 15, 2, 0, ZoneOffset.UTC);

    @Test
    void tlsHopNamesClientTlsAndSingleRecipient() throws Exception {
        String h = ReceivedHeader.build("mail.example.com", true, InetAddress.getByName("203.0.113.5"),
                "mx.proxy.test", new TlsInfo("TLSv1.3", "TLS_AES_256_GCM_SHA384", "X25519MLKEM768"),
                false, "0123456789abcdef", List.of("user@acme.com"), NOW);
        assertThat(h).isEqualTo("Received: from mail.example.com ([203.0.113.5])\r\n"
                + "\tby mx.proxy.test (smtp-proxy) with ESMTPS (TLSv1.3 TLS_AES_256_GCM_SHA384 X25519MLKEM768)\r\n"
                + "\tid 0123456789abcdef for <user@acme.com>; Tue, 8 Dec 2026 10:15:02 +0000\r\n");
    }

    @Test
    void protocolKeywordsFollowRfc3848() {
        assertThat(ReceivedHeader.protocol(false, true, true)).isEqualTo("SMTP");
        assertThat(ReceivedHeader.protocol(true, false, false)).isEqualTo("ESMTP");
        assertThat(ReceivedHeader.protocol(true, true, false)).isEqualTo("ESMTPS");
        assertThat(ReceivedHeader.protocol(true, false, true)).isEqualTo("ESMTPA");
        assertThat(ReceivedHeader.protocol(true, true, true)).isEqualTo("ESMTPSA");
    }

    @Test
    void ipv6UsesTheIpv6AddressLiteral() throws Exception {
        assertThat(ReceivedHeader.addressLiteral(InetAddress.getByName("2001:db8::1")))
                .isEqualTo("[IPv6:2001:db8:0:0:0:0:0:1]");
    }

    @Test
    void severalRecipientsAreNotListed() throws Exception {
        String h = ReceivedHeader.build("a.test", true, InetAddress.getByName("192.0.2.1"), "mx.test", null,
                false, "id1", List.of("a@acme.com", "b@acme.com"), NOW);
        assertThat(h).contains("\tid id1; ").doesNotContain(" for ");
    }

    @Test
    void clientControlledTextCannotInjectHeadersOrForgeAHop() throws Exception {
        String h = ReceivedHeader.build("evil.test)\r\nReceived: from forged (x) by y; z",
                true, InetAddress.getByName("192.0.2.1"), "mx.test", null, false, "id1",
                List.of("\"odd; (local)\"@acme.com"), NOW);
        // Only the three folded lines we wrote: no new header line, no extra comment.
        assertThat(h.split("\r\n")).hasSize(3);
        assertThat(h.split("\r\n")[0]).startsWith("Received: from evil.test___Received:_from_forged__x__by_y__z ");
        assertThat(h).doesNotContain(" for ");
    }

    @Test
    void missingHeloAndAddressStillGiveAValidHeader() {
        String h = ReceivedHeader.build("", true, null, "mx.test", null, false, "id1", List.of(), NOW);
        assertThat(h).startsWith("Received: from unknown\r\n\tby mx.test (smtp-proxy) with ESMTP\r\n");
    }

    @Test
    void longHeloIsCut() {
        assertThat(ReceivedHeader.heloName("a".repeat(1000))).hasSize(255);
    }
}
