package com.smtpproxy.ai.extract;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;

/** Test plan AI-02: only headers and the text body leave the gateway; attachments never do. */
class MessageTextExtractorTest {

    private final MessageTextExtractor extractor = new MessageTextExtractor(10_000);

    private ExtractedMessage extract(String eml) throws Exception {
        return extractor.extract(eml.replace("\n", "\r\n").getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void attachmentsAreNeverRead() throws Exception {
        String secret = Base64.getMimeEncoder().encodeToString("ATTACHMENT-SECRET-4242".getBytes());
        ExtractedMessage m = extract("""
                From: "Dana Ruiz" <dana@evil.test>
                To: ap@example.com
                Subject: Invoice
                MIME-Version: 1.0
                Content-Type: multipart/mixed; boundary="b1"

                --b1
                Content-Type: text/plain; charset=utf-8

                Please pay the attached invoice today.
                --b1
                Content-Type: text/plain; name="notes.txt"
                Content-Disposition: attachment; filename="notes.txt"

                ATTACHMENT-SECRET-PLAIN
                --b1
                Content-Type: application/pdf; name="inv.pdf"
                Content-Transfer-Encoding: base64

                %s
                --b1--
                """.formatted(secret));
        assertThat(m.body()).isEqualTo("Please pay the attached invoice today.");
        assertThat(m.toString()).doesNotContain("ATTACHMENT-SECRET");
        assertThat(m.headers()).containsEntry("From", "\"Dana Ruiz\" <dana@evil.test>")
                .containsEntry("Subject", "Invoice");
    }

    @Test
    void textAttachmentFirstIsStillSkipped() throws Exception {
        ExtractedMessage m = extract("""
                Subject: x
                Content-Type: multipart/mixed; boundary="b"

                --b
                Content-Type: text/plain
                Content-Disposition: attachment; filename="a.txt"

                ATTACHED
                --b
                Content-Type: text/plain

                body text
                --b--
                """);
        assertThat(m.body()).isEqualTo("body text");
    }

    @Test
    void htmlOnlyBodyIsReducedToText() throws Exception {
        ExtractedMessage m = extract("""
                Subject: =?UTF-8?B?VXJnZW50IHdpcmU=?=
                Content-Type: text/html; charset=utf-8

                <html><head><style>p{color:red}</style></head><body><p>Hi&nbsp;Sam,</p>
                <script>alert(1)</script><div>Wire &amp; confirm today</div></body></html>
                """);
        assertThat(m.headers()).containsEntry("Subject", "Urgent wire");
        assertThat(m.body()).contains("Hi Sam,").contains("Wire & confirm today")
                .doesNotContain("color").doesNotContain("alert").doesNotContain("<");
    }

    @Test
    void alternativePrefersPlainText() throws Exception {
        ExtractedMessage m = extract("""
                Subject: x
                Content-Type: multipart/alternative; boundary="a"

                --a
                Content-Type: text/html

                <p>HTML version</p>
                --a
                Content-Type: text/plain

                Plain version
                --a--
                """);
        assertThat(m.body()).isEqualTo("Plain version");
    }

    @Test
    void forwardedMessagesAreNotFollowed() throws Exception {
        ExtractedMessage m = extract("""
                Subject: fwd
                Content-Type: multipart/mixed; boundary="f"

                --f
                Content-Type: message/rfc822

                Subject: inner
                Content-Type: text/plain

                INNER-TEXT
                --f--
                """);
        assertThat(m.body()).isEmpty();
    }

    @Test
    void longBodyIsTruncated() throws Exception {
        ExtractedMessage m = new MessageTextExtractor(100).extract(
                ("Subject: x\r\n\r\n" + "a".repeat(5_000)).getBytes(StandardCharsets.UTF_8));
        assertThat(m.body()).hasSize(100);
        assertThat(m.truncated()).isTrue();
    }
}
