package com.smtpproxy.quarantine.api;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Reads the header section of a raw RFC 5322 message, for the portal's header view (Phase 9d).
 *
 * <p>Folded lines are unfolded and the values are returned as they appear (encoded words such as
 * {@code =?UTF-8?B?...?=} are not decoded). Bytes are read as UTF-8, which covers both ASCII and
 * RFC 6532 headers; anything else shows as U+FFFD. Only the header section is read: the body is
 * never returned.
 */
final class MessageHeaders {

    /** Most bytes of the message read for its headers. */
    static final int MAX_HEADER_BYTES = 64 * 1024;

    /** Most header fields returned. */
    static final int MAX_FIELDS = 500;

    record Field(String name, String value) {}

    /**
     * @param truncated the header section was longer than {@value #MAX_HEADER_BYTES} bytes or had
     *                  more than {@value #MAX_FIELDS} fields, so the list is incomplete
     */
    record Parsed(List<Field> headers, boolean truncated) {}

    private MessageHeaders() {}

    /**
     * Parses the header section from the start of a message.
     *
     * @param prefix   the first bytes of the message
     * @param complete whether {@code prefix} is the whole message (it may then end without a
     *                 blank line, i.e. have no body)
     */
    static Parsed parse(byte[] prefix, boolean complete) {
        int end = headerEnd(prefix);
        boolean truncated = end < 0 && !complete;
        String section = new String(prefix, 0, end < 0 ? prefix.length : end, StandardCharsets.UTF_8);
        String[] lines = section.split("\r?\n", -1);
        if (truncated && lines.length > 0) {
            // The last line was cut off mid-field.
            lines = java.util.Arrays.copyOf(lines, lines.length - 1);
        }

        List<Field> fields = new ArrayList<>();
        StringBuilder current = null;
        for (String line : lines) {
            if (line.isEmpty()) continue;
            if ((line.charAt(0) == ' ' || line.charAt(0) == '\t') && current != null) {
                current.append(line);   // unfold: the line break goes, the whitespace stays
                continue;
            }
            if (current != null && !add(fields, current)) return new Parsed(fields, true);
            current = new StringBuilder(line);
        }
        if (current != null && !add(fields, current)) return new Parsed(fields, true);
        return new Parsed(List.copyOf(fields), truncated);
    }

    /**
     * The first value of header {@code name} (case-insensitive) in a whole message, as it appears
     * (unfolded, encoded words not decoded), or {@code null} if there is none. Reads at most
     * {@value #MAX_HEADER_BYTES} bytes.
     */
    static String firstValue(byte[] message, String name) {
        int n = Math.min(message.length, MAX_HEADER_BYTES);
        byte[] prefix = n == message.length ? message : java.util.Arrays.copyOf(message, n);
        for (Field f : parse(prefix, n == message.length).headers()) {
            if (f.name().equalsIgnoreCase(name)) return f.value();
        }
        return null;
    }

    /** Adds one unfolded line; false when the field limit is reached. Lines without a colon are skipped. */
    private static boolean add(List<Field> fields, StringBuilder line) {
        int colon = line.indexOf(":");
        if (colon <= 0) return true;
        if (fields.size() >= MAX_FIELDS) return false;
        fields.add(new Field(line.substring(0, colon).strip(), line.substring(colon + 1).strip()));
        return true;
    }

    /** Index where the blank line ending the header section starts, or -1 if there is none. */
    private static int headerEnd(byte[] b) {
        for (int i = 0; i < b.length - 1; i++) {
            if (b[i] != '\n') continue;
            if (b[i + 1] == '\n') return i;
            if (b[i + 1] == '\r' && i + 2 < b.length && b[i + 2] == '\n') return i;
        }
        return -1;
    }
}
