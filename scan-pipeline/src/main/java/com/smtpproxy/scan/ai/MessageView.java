package com.smtpproxy.scan.ai;

import org.apache.james.mime4j.MimeException;
import org.apache.james.mime4j.codec.DecodeMonitor;
import org.apache.james.mime4j.codec.DecoderUtil;
import org.apache.james.mime4j.dom.address.Address;
import org.apache.james.mime4j.dom.address.AddressList;
import org.apache.james.mime4j.dom.address.Group;
import org.apache.james.mime4j.dom.address.Mailbox;
import org.apache.james.mime4j.field.address.LenientAddressParser;
import org.apache.james.mime4j.message.DefaultBodyDescriptorBuilder;
import org.apache.james.mime4j.message.MaximalBodyDescriptor;
import org.apache.james.mime4j.stream.BodyDescriptor;
import org.apache.james.mime4j.stream.EntityState;
import org.apache.james.mime4j.stream.Field;
import org.apache.james.mime4j.stream.MimeConfig;
import org.apache.james.mime4j.stream.MimeTokenStream;
import org.apache.james.mime4j.stream.RecursionMode;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * What the AI check needs from a message, read in one streaming pass: the top-level address and
 * subject headers, and the first text body ({@code text/plain}, else {@code text/html}).
 * Attachments and forwarded messages are skipped without being buffered, so a 25 MB message with
 * a PDF costs no more than its text.
 *
 * <p>{@link #reducedMessage()} renders a small single-part RFC 5322 message from it. That is what
 * the proxy sends to the ai-gateway, which still does its own extraction, token cap and PII
 * redaction (10b) on it: the gateway caps messages at {@code AI_MAX_MESSAGE_BYTES} (1 MB), and the
 * attachments it would skip anyway needn't cross the network.
 */
public final class MessageView {

    /** Headers kept for the gateway, in this order: the ones its extractor reads. */
    static final List<String> HEADERS = List.of("Subject", "From", "Reply-To", "To", "Cc", "Date");
    /** Characters of body kept. Above the gateway's {@code AI_MAX_BODY_CHARS} (50,000), below its 1 MB cap. */
    static final int MAX_BODY_CHARS = 200_000;
    private static final int MAX_HEADER_CHARS = 2_000;

    /** Authentication-Results fields kept, top first; more is never needed. */
    private static final int MAX_AUTH_RESULTS = 10;

    private final Map<String, String> rawHeaders;
    private final List<String> authResults;
    private final boolean bulk;
    private final String body;
    private final boolean html;

    private MessageView(Map<String, String> rawHeaders, List<String> authResults, boolean bulk, String body,
                        boolean html) {
        this.rawHeaders = rawHeaders;
        this.authResults = List.copyOf(authResults);
        this.bulk = bulk;
        this.body = body;
        this.html = html;
    }

    /** @throws IOException when the message can't be read or parsed at all */
    public static MessageView parse(InputStream in) throws IOException {
        MimeConfig config = new MimeConfig.Builder()
                .setMaxLineLen(-1).setMaxHeaderLen(-1).setMaxHeaderCount(-1).build();
        MimeTokenStream stream = new MimeTokenStream(config, DecodeMonitor.SILENT,
                new DefaultBodyDescriptorBuilder());
        // A forwarded message (message/rfc822) is a body token, never parsed into.
        stream.setRecursionMode(RecursionMode.M_NO_RECURSE);
        stream.parse(in);

        Map<String, String> headers = new LinkedHashMap<>();
        List<String> authResults = new java.util.ArrayList<>();
        boolean bulk = false;
        String plain = null;
        String htmlBody = null;
        boolean topHeader = true;
        try {
            for (EntityState state = stream.getState(); state != EntityState.T_END_OF_STREAM;
                 state = stream.next()) {
                switch (state) {
                    case T_FIELD -> {
                        if (!topHeader) break;
                        Field f = stream.getField();
                        if ("Authentication-Results".equalsIgnoreCase(f.getName()) && f.getBody() != null
                                && authResults.size() < MAX_AUTH_RESULTS) {
                            authResults.add(f.getBody().replaceAll("\\s+", " ").strip());
                        }
                        if (isBulkMarker(f)) bulk = true;
                        String name = canonicalName(f.getName());
                        if (name != null && !headers.containsKey(name) && f.getBody() != null) {
                            String v = f.getBody();
                            headers.put(name, v.length() > MAX_HEADER_CHARS ? v.substring(0, MAX_HEADER_CHARS) : v);
                        }
                    }
                    case T_END_HEADER -> topHeader = false;
                    case T_BODY -> {
                        BodyDescriptor bd = stream.getBodyDescriptor();
                        if (isAttachment(bd)) break;
                        String type = bd.getMimeType() == null ? "" : bd.getMimeType().toLowerCase(Locale.ROOT);
                        if (plain == null && type.equals("text/plain")) {
                            plain = read(stream.getDecodedInputStream(), bd.getCharset());
                        } else if (htmlBody == null && type.equals("text/html")) {
                            htmlBody = read(stream.getDecodedInputStream(), bd.getCharset());
                        }
                    }
                    default -> { }
                }
                if (plain != null) break;   // the first plain part wins; nothing after it is needed
            }
        } catch (MimeException | RuntimeException e) {
            throw new IOException("unparseable message", e);
        }
        if (plain != null) return new MessageView(headers, authResults, bulk, plain, false);
        if (htmlBody != null) return new MessageView(headers, authResults, bulk, htmlBody, true);
        return new MessageView(headers, authResults, bulk, "", false);
    }

    /** {@code List-Unsubscribe}, {@code List-Id}, or {@code Precedence: bulk|list}: mailing-list mail. */
    private static boolean isBulkMarker(Field f) {
        String n = f.getName();
        if ("List-Unsubscribe".equalsIgnoreCase(n) || "List-Id".equalsIgnoreCase(n)) return true;
        return "Precedence".equalsIgnoreCase(n) && f.getBody() != null
                && f.getBody().strip().toLowerCase(Locale.ROOT).matches("bulk|list");
    }

    /** Whether the message carries mailing-list headers. */
    public boolean bulk() {
        return bulk;
    }

    private static String canonicalName(String name) {
        for (String h : HEADERS) {
            if (h.equalsIgnoreCase(name)) return h;
        }
        return null;
    }

    private static boolean isAttachment(BodyDescriptor bd) {
        if (bd instanceof MaximalBodyDescriptor m) {
            return "attachment".equalsIgnoreCase(m.getContentDispositionType())
                    || m.getContentDispositionFilename() != null;
        }
        return false;
    }

    private static String read(InputStream decoded, String charsetName) {
        Charset cs;
        try {
            cs = charsetName != null ? Charset.forName(charsetName) : StandardCharsets.US_ASCII;
        } catch (RuntimeException e) {
            cs = StandardCharsets.UTF_8;
        }
        StringBuilder sb = new StringBuilder();
        char[] buf = new char[8192];
        try (Reader r = new InputStreamReader(decoded, cs)) {
            int n;
            while (sb.length() < MAX_BODY_CHARS
                    && (n = r.read(buf, 0, Math.min(buf.length, MAX_BODY_CHARS - sb.length()))) > 0) {
                sb.append(buf, 0, n);
            }
        } catch (IOException e) {
            // A body that stops decoding part-way: keep what was read.
        }
        return sb.toString();
    }

    /** The message's {@code Authentication-Results} fields, unfolded, topmost (newest) first. */
    public List<String> authenticationResults() {
        return authResults;
    }

    /** The decoded subject, or empty. */
    public String subject() {
        String raw = rawHeaders.get("Subject");
        return raw == null ? "" : decode(raw);
    }

    /** The body text; HTML is reduced to its text. */
    public String bodyText() {
        return html ? htmlToText(body) : body;
    }

    /** The first From mailbox, or {@code null}. */
    public Mailbox from() {
        return firstMailbox(rawHeaders.get("From"));
    }

    /** The first Reply-To mailbox, or {@code null}. */
    public Mailbox replyTo() {
        return firstMailbox(rawHeaders.get("Reply-To"));
    }

    private static Mailbox firstMailbox(String raw) {
        if (raw == null || raw.isBlank()) return null;
        try {
            AddressList list = LenientAddressParser.DEFAULT.parseAddressList(raw);
            for (Address a : list) {
                if (a instanceof Mailbox m) return m;
                if (a instanceof Group g && !g.getMailboxes().isEmpty()) return g.getMailboxes().get(0);
            }
        } catch (RuntimeException e) {
            // unparseable address header: treated as absent
        }
        return null;
    }

    private static String decode(String raw) {
        return DecoderUtil.decodeEncodedWords(raw, DecodeMonitor.SILENT).replaceAll("\\s+", " ").strip();
    }

    /**
     * A single-part message with the kept headers (as they arrived, encoded words intact) and the
     * body as UTF-8, at most {@link #MAX_BODY_CHARS} characters.
     */
    public byte[] reducedMessage() {
        StringBuilder sb = new StringBuilder();
        rawHeaders.forEach((name, value) ->
                sb.append(name).append(": ").append(value.replaceAll("\\r?\\n(?![ \\t])", "\r\n ")).append("\r\n"));
        sb.append("MIME-Version: 1.0\r\n");
        sb.append("Content-Type: text/").append(html ? "html" : "plain").append("; charset=UTF-8\r\n");
        sb.append("Content-Transfer-Encoding: 8bit\r\n\r\n");
        sb.append(body.replaceAll("\\r?\\n", "\r\n"));
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static String htmlToText(String html) {
        return html.replaceAll("(?is)<(script|style|head)\\b.*?</\\1\\s*>", " ")
                .replaceAll("(?s)<!--.*?-->", " ")
                .replaceAll("(?i)<\\s*(br|/p|/div|/tr|/li|/h[1-6])\\b[^>]*>", "\n")
                .replaceAll("(?s)<[^>]*>", " ")
                .replace("&nbsp;", " ").replace("&amp;", "&");
    }
}
