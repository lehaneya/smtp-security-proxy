package com.smtpproxy.common.tls;

import java.util.Optional;

/**
 * Reads the key-exchange group the server chose from the first TLS records it sends.
 *
 * <p>JSSE has no public API for the negotiated named group. In TLS 1.3 the server's choice is
 * in the {@code key_share} extension of its ServerHello (or HelloRetryRequest), which is sent
 * before encryption starts, so it can be read from the wire: inbound from the bytes our
 * server writes, outbound from the bytes the upstream sends us.
 */
public final class ServerHelloParser {

    private ServerHelloParser() {}

    /** Outcome of feeding bytes: still waiting, found, or not TLS 1.3 / not parseable. */
    public sealed interface Result {
        record NeedMore() implements Result {}
        /** {@code group} is the IANA TLS NamedGroup code point. */
        record Found(int group, boolean tls13) implements Result {}
        record NotFound(String reason) implements Result {}
    }

    private static final int HANDSHAKE = 22;
    private static final int SERVER_HELLO = 2;
    private static final int EXT_SUPPORTED_VERSIONS = 43;
    private static final int EXT_KEY_SHARE = 51;

    /**
     * Parses the start of a server's byte stream. Only the first handshake record is read; a
     * ServerHello split over several records is treated as not found.
     */
    public static Result parse(byte[] buf, int len) {
        if (len < 5) return new Result.NeedMore();
        if ((buf[0] & 0xff) != HANDSHAKE) return new Result.NotFound("first record is not a handshake");
        int recLen = u16(buf, 3);
        if (len < 5 + 4) return new Result.NeedMore();
        int p = 5;
        if ((buf[p] & 0xff) != SERVER_HELLO) return new Result.NotFound("first message is not a ServerHello");
        int hsLen = u24(buf, p + 1);
        if (hsLen + 4 > recLen) return new Result.NotFound("ServerHello spans records");
        if (len < 5 + 4 + hsLen) return new Result.NeedMore();
        int end = p + 4 + hsLen;
        p += 4;
        p += 2;                 // legacy_version
        p += 32;                // random
        if (p >= end) return new Result.NotFound("short ServerHello");
        int sidLen = buf[p] & 0xff;
        p += 1 + sidLen;
        p += 2;                 // cipher_suite
        p += 1;                 // legacy_compression_method
        if (p + 2 > end) return new Result.Found(-1, false);   // TLS 1.2 without extensions
        int extEnd = p + 2 + u16(buf, p);
        p += 2;
        if (extEnd > end) return new Result.NotFound("bad extensions length");
        boolean tls13 = false;
        int group = -1;
        while (p + 4 <= extEnd) {
            int type = u16(buf, p);
            int elen = u16(buf, p + 2);
            int body = p + 4;
            if (body + elen > extEnd) return new Result.NotFound("bad extension length");
            if (type == EXT_SUPPORTED_VERSIONS && elen == 2) {
                tls13 = u16(buf, body) == 0x0304;
            } else if (type == EXT_KEY_SHARE && elen >= 2) {
                // ServerHello: KeyShareEntry (group, key_exchange); HelloRetryRequest: group only.
                group = u16(buf, body);
            }
            p = body + elen;
        }
        return new Result.Found(group, tls13);
    }

    private static int u16(byte[] b, int i) {
        return ((b[i] & 0xff) << 8) | (b[i + 1] & 0xff);
    }

    private static int u24(byte[] b, int i) {
        return ((b[i] & 0xff) << 16) | ((b[i + 1] & 0xff) << 8) | (b[i + 2] & 0xff);
    }
}
