package com.smtpproxy.proxy;

import com.smtpproxy.common.tls.TlsInfo;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Builds the {@code Received:} trace header the proxy prepends to every message it accepts
 * (RFC 5321 §4.4), with the protocol keywords of RFC 3848.
 *
 * <p>Downstream systems read it: Exchange Online's Enhanced Filtering (skip listing) and
 * Gmail's inbound gateway look past our hop to the sender's real IP, and loop detection counts
 * our hops (Phase 11). It is written into the message at DATA, so the scanners, the quarantine
 * store and a later release all carry the same trace.
 *
 * <pre>
 * Received: from mail.example.com ([203.0.113.5])
 *	by mx.proxy.example (smtp-proxy) with ESMTPS (TLSv1.3 TLS_AES_256_GCM_SHA384 X25519MLKEM768)
 *	id 3f9c0a1b2d4e6f70 for &lt;user@acme.com&gt;; Tue, 8 Dec 2026 10:15:02 +0000
 * </pre>
 *
 * <p>Everything the client chose (HELO name, recipient) is reduced to characters that can't
 * break the header or its comments, so a client can't inject header lines or forge a hop.
 */
final class ReceivedHeader {

    /** HELO names: domain or address literal characters only, anything else becomes '_'. */
    private static final Pattern HELO_UNSAFE = Pattern.compile("[^A-Za-z0-9.\\-:\\[\\]]");
    /** Recipients shown in "for": a plain address only; anything else is left out. */
    private static final Pattern SAFE_ADDRESS = Pattern.compile("[A-Za-z0-9.!#$%&'*+/=?^_`{|}~\\-]+@[A-Za-z0-9.\\-]+");
    private static final Pattern TLS_TOKEN = Pattern.compile("[A-Za-z0-9_.\\-]+");
    private static final int MAX_HELO = 255;
    static final DateTimeFormatter DATE =
            DateTimeFormatter.ofPattern("EEE, d MMM yyyy HH:mm:ss Z", Locale.ROOT);

    private ReceivedHeader() {}

    /**
     * @param helo          the EHLO/HELO argument, or blank when the client sent none
     * @param extended      the client greeted with EHLO (ESMTP) rather than HELO
     * @param client        the connecting address, or {@code null} if unknown
     * @param byHost        our host name ({@code SMTP_HOSTNAME})
     * @param tls           what the inbound TLS handshake negotiated, or {@code null} for plain text
     * @param authenticated the client authenticated with SMTP AUTH
     * @param id            a per-message id, also logged, to tie the header to our logs
     * @param recipients    the envelope recipients; named only when there is exactly one
     * @param now           the time of receipt
     * @return the header, folded with CRLF + TAB and ending in CRLF
     */
    static String build(String helo, boolean extended, InetAddress client, String byHost, TlsInfo tls,
                        boolean authenticated, String id, List<String> recipients, ZonedDateTime now) {
        StringBuilder h = new StringBuilder("Received: from ").append(heloName(helo));
        if (client != null) h.append(" (").append(addressLiteral(client)).append(')');
        h.append("\r\n\tby ").append(heloName(byHost)).append(" (smtp-proxy) with ")
                .append(protocol(extended, tls != null, authenticated));
        String tlsComment = tlsComment(tls);
        if (tlsComment != null) h.append(' ').append(tlsComment);
        h.append("\r\n\tid ").append(id);
        if (recipients != null && recipients.size() == 1 && SAFE_ADDRESS.matcher(recipients.get(0)).matches()) {
            h.append(" for <").append(recipients.get(0)).append('>');
        }
        h.append("; ").append(DATE.format(now)).append("\r\n");
        return h.toString();
    }

    static byte[] bytes(String header) {
        return header.getBytes(StandardCharsets.US_ASCII);
    }

    /** RFC 3848: SMTP for HELO; ESMTP, plus S for TLS and A for AUTH. */
    static String protocol(boolean extended, boolean tls, boolean authenticated) {
        if (!extended) return "SMTP";
        return "ESMTP" + (tls ? "S" : "") + (authenticated ? "A" : "");
    }

    static String heloName(String helo) {
        if (helo == null || helo.isBlank()) return "unknown";
        String s = HELO_UNSAFE.matcher(helo.trim()).replaceAll("_");
        return s.length() > MAX_HELO ? s.substring(0, MAX_HELO) : s;
    }

    /** {@code [192.0.2.1]} or {@code [IPv6:2001:db8::1]} (RFC 5321 §4.1.3). */
    static String addressLiteral(InetAddress address) {
        if (address instanceof Inet6Address v6) {
            String text = v6.getHostAddress();
            int zone = text.indexOf('%');
            return "[IPv6:" + (zone >= 0 ? text.substring(0, zone) : text) + "]";
        }
        return "[" + address.getHostAddress() + "]";
    }

    private static String tlsComment(TlsInfo tls) {
        if (tls == null) return null;
        StringBuilder c = new StringBuilder("(");
        for (String part : new String[]{tls.protocol(), tls.cipherSuite(), tls.namedGroup()}) {
            if (part != null && TLS_TOKEN.matcher(part).matches()) {
                if (c.length() > 1) c.append(' ');
                c.append(part);
            }
        }
        return c.length() > 1 ? c.append(')').toString() : null;
    }
}
