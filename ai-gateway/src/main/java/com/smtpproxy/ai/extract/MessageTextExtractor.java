package com.smtpproxy.ai.extract;

import org.apache.james.mime4j.codec.DecodeMonitor;
import org.apache.james.mime4j.codec.DecoderUtil;
import org.apache.james.mime4j.dom.Body;
import org.apache.james.mime4j.dom.Entity;
import org.apache.james.mime4j.dom.Message;
import org.apache.james.mime4j.dom.Multipart;
import org.apache.james.mime4j.dom.TextBody;
import org.apache.james.mime4j.message.DefaultMessageBuilder;
import org.apache.james.mime4j.stream.Field;
import org.apache.james.mime4j.stream.MimeConfig;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.Reader;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Data minimisation step one (10b): reduces a raw RFC 5322 message to selected headers and one
 * text body. Attachments, inline images, nested messages and every non-text part are skipped
 * without being read, so they can never reach a provider.
 *
 * <p>The first {@code text/plain} part that is not an attachment wins; failing that, the first
 * {@code text/html} part, reduced to its text.
 */
public class MessageTextExtractor {

    static final List<String> HEADERS = List.of("Subject", "From", "Reply-To", "To", "Cc", "Date");
    private static final int MAX_HEADER_CHARS = 1_000;

    private static final Pattern SCRIPT_STYLE = Pattern.compile("(?is)<(script|style|head)\\b.*?</\\1\\s*>");
    private static final Pattern COMMENT = Pattern.compile("(?s)<!--.*?-->");
    private static final Pattern BLOCK_END = Pattern.compile("(?i)<\\s*(br|/p|/div|/tr|/li|/h[1-6]|/table)\\b[^>]*>");
    private static final Pattern TAG = Pattern.compile("(?s)<[^>]*>");
    private static final Pattern BLANK_LINES = Pattern.compile("\\n[ \\t]*\\n([ \\t]*\\n)+");
    private static final Pattern SPACES = Pattern.compile("[ \\t\\x0B\\f\\r]+");

    private final int maxBodyChars;

    /** @param maxBodyChars the body is cut here; the token cap (10b) comes on top */
    public MessageTextExtractor(int maxBodyChars) {
        this.maxBodyChars = maxBodyChars;
    }

    /** @throws IOException when the message can't be parsed at all */
    public ExtractedMessage extract(byte[] raw) throws IOException {
        DefaultMessageBuilder builder = new DefaultMessageBuilder();
        builder.setMimeEntityConfig(MimeConfig.PERMISSIVE);
        builder.setDecodeMonitor(DecodeMonitor.SILENT);
        Message message;
        try {
            message = builder.parseMessage(new ByteArrayInputStream(raw));
        } catch (RuntimeException e) {
            throw new IOException("unparseable message", e);
        }
        try {
            Map<String, String> headers = new LinkedHashMap<>();
            for (String name : HEADERS) {
                Field f = message.getHeader() == null ? null : message.getHeader().getField(name);
                if (f == null || f.getBody() == null) continue;
                String value = DecoderUtil.decodeEncodedWords(f.getBody(), DecodeMonitor.SILENT)
                        .replaceAll("\\s+", " ").strip();
                if (value.length() > MAX_HEADER_CHARS) value = value.substring(0, MAX_HEADER_CHARS);
                if (!value.isEmpty()) headers.put(name, value);
            }

            String body = findText(message, "plain")
                    .or(() -> findText(message, "html").map(MessageTextExtractor::htmlToText))
                    .orElse("");
            body = normalise(body);
            boolean truncated = body.length() > maxBodyChars;
            if (truncated) body = body.substring(0, maxBodyChars);
            return new ExtractedMessage(headers, body, truncated);
        } finally {
            message.dispose();
        }
    }

    private Optional<String> findText(Entity entity, String subType) {
        if (isAttachment(entity)) return Optional.empty();
        Body body = entity.getBody();
        if (body instanceof Multipart mp) {
            for (Entity part : mp.getBodyParts()) {
                Optional<String> found = findText(part, subType);
                if (found.isPresent()) return found;
            }
            return Optional.empty();
        }
        // A nested message/rfc822 is a forwarded mail or attachment: not followed.
        if (body instanceof TextBody text && ("text/" + subType).equalsIgnoreCase(entity.getMimeType())) {
            return Optional.of(read(text));
        }
        return Optional.empty();
    }

    private static boolean isAttachment(Entity entity) {
        return "attachment".equalsIgnoreCase(entity.getDispositionType()) || entity.getFilename() != null;
    }

    private String read(TextBody text) {
        // Read only a little past the cap: a huge body must not fill memory.
        int limit = maxBodyChars * 4 + 1;
        StringBuilder sb = new StringBuilder();
        char[] buf = new char[8192];
        try (Reader r = text.getReader()) {
            int n;
            while (sb.length() < limit && (n = r.read(buf, 0, Math.min(buf.length, limit - sb.length()))) > 0) {
                sb.append(buf, 0, n);
            }
        } catch (IOException e) {
            // A body that stops decoding part-way: keep what was read.
        }
        return sb.toString();
    }

    static String htmlToText(String html) {
        String s = COMMENT.matcher(html).replaceAll(" ");
        s = SCRIPT_STYLE.matcher(s).replaceAll(" ");
        s = BLOCK_END.matcher(s).replaceAll("\n");
        s = TAG.matcher(s).replaceAll(" ");
        return s.replace("&nbsp;", " ").replace("&lt;", "<").replace("&gt;", ">")
                .replace("&quot;", "\"").replace("&#39;", "'").replace("&amp;", "&");
    }

    private static String normalise(String s) {
        s = s.replace("\r\n", "\n");
        s = SPACES.matcher(s).replaceAll(" ");
        s = BLANK_LINES.matcher(s).replaceAll("\n\n");
        return s.strip();
    }
}
