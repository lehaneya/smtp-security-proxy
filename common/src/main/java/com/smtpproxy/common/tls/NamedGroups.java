package com.smtpproxy.common.tls;

import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** IANA TLS NamedGroup code points we can name, and which of them are post-quantum. */
public final class NamedGroups {

    private NamedGroups() {}

    private static final Map<Integer, String> NAMES = Map.ofEntries(
            Map.entry(0x0017, "secp256r1"),
            Map.entry(0x0018, "secp384r1"),
            Map.entry(0x0019, "secp521r1"),
            Map.entry(0x001d, "x25519"),
            Map.entry(0x001e, "x448"),
            Map.entry(0x0100, "ffdhe2048"),
            Map.entry(0x0101, "ffdhe3072"),
            Map.entry(0x0102, "ffdhe4096"),
            Map.entry(0x0103, "ffdhe6144"),
            Map.entry(0x0104, "ffdhe8192"),
            Map.entry(0x0200, "MLKEM512"),
            Map.entry(0x0201, "MLKEM768"),
            Map.entry(0x0202, "MLKEM1024"),
            Map.entry(0x11eb, "SecP256r1MLKEM768"),
            Map.entry(0x11ec, "X25519MLKEM768"),
            Map.entry(0x11ed, "SecP384r1MLKEM1024"));

    /** The group's name, {@code 0x<hex>} for one we don't know, or {@code null} for {@code < 0}. */
    public static String name(int codePoint) {
        if (codePoint < 0) return null;
        String n = NAMES.get(codePoint);
        return n != null ? n : String.format("0x%04x", codePoint);
    }

    /** Hybrid groups: ML-KEM combined with a classical ECDH share (draft-ietf-tls-ecdhe-mlkem). */
    private static final Set<String> HYBRID = Set.of("X25519MLKEM768", "SECP256R1MLKEM768", "SECP384R1MLKEM1024");

    /** ML-KEM, alone or in a hybrid: resistant to harvest-now-decrypt-later. */
    public static boolean isPostQuantum(String name) {
        return name != null && name.toUpperCase(Locale.ROOT).contains("MLKEM");
    }

    /**
     * ML-KEM combined with a classical key exchange, so the hop stays secure if either half is
     * broken. The only kind a hop that requires post-quantum TLS offers.
     */
    public static boolean isHybridPostQuantum(String name) {
        return name != null && HYBRID.contains(name.toUpperCase(Locale.ROOT));
    }

    /** ML-KEM on its own, without a classical share. */
    public static boolean isPurePostQuantum(String name) {
        return isPostQuantum(name) && !isHybridPostQuantum(name);
    }
}
