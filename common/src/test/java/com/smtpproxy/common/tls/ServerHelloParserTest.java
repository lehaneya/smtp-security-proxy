package com.smtpproxy.common.tls;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;

import static org.assertj.core.api.Assertions.assertThat;

class ServerHelloParserTest {

    @Test
    void readsTheKeyShareGroupOfATls13ServerHello() {
        byte[] hello = serverHello(0x11ec, true);
        assertThat(ServerHelloParser.parse(hello, hello.length))
                .isEqualTo(new ServerHelloParser.Result.Found(0x11ec, true));
        assertThat(NamedGroups.name(0x11ec)).isEqualTo("X25519MLKEM768");
        assertThat(NamedGroups.isPostQuantum("X25519MLKEM768")).isTrue();
        assertThat(NamedGroups.isPostQuantum("x25519")).isFalse();
    }

    @Test
    void waitsForTheWholeMessage() {
        byte[] hello = serverHello(0x001d, true);
        for (int n = 0; n < hello.length; n++) {
            assertThat(ServerHelloParser.parse(hello, n)).isInstanceOf(ServerHelloParser.Result.NeedMore.class);
        }
    }

    @Test
    void tls12HasNoKeyShare() {
        byte[] hello = serverHello(-1, false);
        assertThat(ServerHelloParser.parse(hello, hello.length))
                .isEqualTo(new ServerHelloParser.Result.Found(-1, false));
    }

    @Test
    void notAHandshakeRecord() {
        byte[] alert = {21, 3, 3, 0, 2, 2, 40};
        assertThat(ServerHelloParser.parse(alert, alert.length)).isInstanceOf(ServerHelloParser.Result.NotFound.class);
    }

    @Test
    void unknownGroupIsNamedByCodePoint() {
        assertThat(NamedGroups.name(0x6399)).isEqualTo("0x6399");
        assertThat(NamedGroups.name(-1)).isNull();
    }

    /** A minimal ServerHello record; {@code group < 0} leaves out key_share. */
    private static byte[] serverHello(int group, boolean tls13) {
        ByteArrayOutputStream ext = new ByteArrayOutputStream();
        if (tls13) { u16(ext, 43); u16(ext, 2); u16(ext, 0x0304); }
        if (group >= 0) { u16(ext, 51); u16(ext, 4); u16(ext, group); u16(ext, 0); }
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        u16(body, 0x0303);
        body.writeBytes(new byte[32]);
        body.write(0);                    // session id length
        u16(body, 0x1301);                // cipher suite
        body.write(0);                    // compression
        u16(body, ext.size());
        body.writeBytes(ext.toByteArray());
        ByteArrayOutputStream rec = new ByteArrayOutputStream();
        rec.write(22); u16(rec, 0x0303); u16(rec, body.size() + 4);
        rec.write(2); rec.write(0); u16(rec, body.size());
        rec.writeBytes(body.toByteArray());
        return rec.toByteArray();
    }

    private static void u16(ByteArrayOutputStream o, int v) { o.write(v >> 8); o.write(v & 0xff); }
}
