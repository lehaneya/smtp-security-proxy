package com.smtpproxy.quarantine.api;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

class MessageHeadersTest {

    private static MessageHeaders.Parsed parse(String s, boolean complete) {
        return MessageHeaders.parse(s.getBytes(StandardCharsets.UTF_8), complete);
    }

    @Test
    void stopsAtTheBlankLineWithCrlfOrBareLf() {
        assertThat(parse("A: 1\r\nB: 2\r\n\r\nC: body\r\n", false).headers())
                .extracting(MessageHeaders.Field::name).containsExactly("A", "B");
        assertThat(parse("A: 1\nB: 2\n\nC: body\n", false).headers())
                .extracting(MessageHeaders.Field::name).containsExactly("A", "B");
    }

    @Test
    void unfoldsContinuationLinesAndKeepsRepeatedFields() {
        var p = parse("Subject: one\r\n  two\r\n\tthree\r\nReceived: a\r\nReceived: b\r\n\r\n", false);
        assertThat(p.headers()).containsExactly(
                new MessageHeaders.Field("Subject", "one  two\tthree"),
                new MessageHeaders.Field("Received", "a"),
                new MessageHeaders.Field("Received", "b"));
        assertThat(p.truncated()).isFalse();
    }

    @Test
    void utf8HeadersAndOddLines() {
        var p = parse("Subject: été\r\nnot a header\r\n: empty name\r\nX-Empty:\r\n\r\n", false);
        assertThat(p.headers()).containsExactly(
                new MessageHeaders.Field("Subject", "été"),
                new MessageHeaders.Field("X-Empty", ""));
    }

    @Test
    void aWholeMessageWithNoBodyIsComplete() {
        var p = parse("A: 1\r\nB: 2", true);
        assertThat(p.headers()).hasSize(2);
        assertThat(p.truncated()).isFalse();
    }

    @Test
    void aCutOffPrefixDropsItsPartialLastLine() {
        var p = parse("A: 1\r\nB: 2\r\nC: cut of", false);
        assertThat(p.headers()).extracting(MessageHeaders.Field::name).containsExactly("A", "B");
        assertThat(p.truncated()).isTrue();
    }

    @Test
    void stopsAtTheFieldLimit() {
        var p = parse("X: 1\r\n".repeat(MessageHeaders.MAX_FIELDS + 5) + "\r\n", false);
        assertThat(p.headers()).hasSize(MessageHeaders.MAX_FIELDS);
        assertThat(p.truncated()).isTrue();
    }

    private static String firstValue(String message, String name) {
        return MessageHeaders.firstValue(message.getBytes(StandardCharsets.UTF_8), name);
    }

    @Test
    void firstValueIsCaseInsensitiveUnfoldedAndRaw() {
        String msg = "From: a@example.com\r\nSUBJECT: =?UTF-8?B?w6l0w6k=?= and\r\n more\r\nSubject: second\r\n\r\nbody";
        assertThat(firstValue(msg, "Subject")).isEqualTo("=?UTF-8?B?w6l0w6k=?= and more");
    }

    @Test
    void firstValueIgnoresTheBodyAndMissingHeaders() {
        assertThat(firstValue("From: a@example.com\r\n\r\nSubject: in the body\r\n", "Subject")).isNull();
        assertThat(firstValue("", "Subject")).isNull();
    }

    @Test
    void firstValueReadsOnlyTheStartOfAHugeMessage() {
        String msg = "Subject: big\r\n\r\n" + "x".repeat(2 * MessageHeaders.MAX_HEADER_BYTES);
        assertThat(firstValue(msg, "Subject")).isEqualTo("big");
    }
}
