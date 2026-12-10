package com.smtpproxy.ai.minimise;

import com.smtpproxy.ai.extract.ExtractedMessage;
import com.smtpproxy.ai.extract.MessageTextExtractor;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Test plan AI-07, AI-08: token cap, then redaction of subject and body, in that order. */
class MessageMinimiserTest {

    /** Stands in for Presidio: redacts 16-digit card numbers, records what it was given. */
    static class CardRedactor implements Redactor {
        static final Pattern CARD = Pattern.compile("\\d{4} \\d{4} \\d{4} \\d{4}");
        final List<List<String>> seen = new ArrayList<>();

        @Override
        public Result redact(List<String> segments) {
            seen.add(segments);
            int n = 0;
            List<String> out = new ArrayList<>();
            for (String s : segments) {
                Matcher m = CARD.matcher(s);
                StringBuilder sb = new StringBuilder();
                while (m.find()) { m.appendReplacement(sb, "<CREDIT_CARD>"); n++; }
                out.add(m.appendTail(sb).toString());
            }
            return new Result(out, n == 0 ? Map.of() : Map.of("CREDIT_CARD", n));
        }
    }

    static byte[] eml(String subject, String body) {
        return ("From: \"Dana Ruiz\" <dana.ruiz.ceo@gmail.test>\r\nTo: ap@example.com\r\nSubject: " + subject
                + "\r\n\r\n" + body + "\r\n").getBytes(StandardCharsets.UTF_8);
    }

    final CardRedactor redactor = new CardRedactor();

    MessageMinimiser minimiser(int cap) {
        return new MessageMinimiser(new MessageTextExtractor(50_000), redactor, cap);
    }

    @Test
    void subjectAndBodyAreRedactedAddressesAreKept() throws Exception {
        MessageMinimiser.Minimised m = minimiser(8_000).minimise(
                eml("Card 4111 1111 1111 1111 on file", "Charge 5500 0000 0000 0004 today."), null);
        ExtractedMessage e = m.email();
        assertThat(e.headers()).containsEntry("Subject", "Card <CREDIT_CARD> on file")
                .containsEntry("From", "\"Dana Ruiz\" <dana.ruiz.ceo@gmail.test>")
                .containsEntry("To", "ap@example.com");
        assertThat(e.body()).isEqualTo("Charge <CREDIT_CARD> today.");
        assertThat(e.truncated()).isFalse();
        assertThat(m.redactions()).containsEntry("CREDIT_CARD", 2);
        assertThat(m.capTokens()).isEqualTo(8_000);
        assertThat(redactor.seen.getFirst()).hasSize(2);
    }

    @Test
    void bodyIsCutToTheBudgetAndPiiAtTheCutIsRedactedWhole() throws Exception {
        String filler = "word ".repeat(400);                               // 2000 chars, ~667 tokens
        String body = filler + "pay 4111 1111 1111 1111 now " + "more ".repeat(2_000);
        MessageMinimiser.Minimised m = minimiser(700).minimise(eml("Invoice", body), null);
        ExtractedMessage e = m.email();

        assertThat(e.truncated()).isTrue();
        assertThat(m.estimatedTokens()).isLessThanOrEqualTo(700);
        assertThat(e.body()).doesNotContain("4111").doesNotContain("1111");
        // The redactor saw the card whole (budget plus margin), not a half-cut number.
        assertThat(redactor.seen.getFirst().getLast()).contains("4111 1111 1111 1111")
                .hasSizeLessThan(body.length());
    }

    @Test
    void aRequestCanOnlyLowerTheCap() throws Exception {
        String body = "text ".repeat(5_000);
        assertThat(minimiser(1_000).minimise(eml("s", body), 200).capTokens()).isEqualTo(200);
        assertThat(minimiser(1_000).minimise(eml("s", body), 200).estimatedTokens()).isLessThanOrEqualTo(200);
        assertThat(minimiser(1_000).minimise(eml("s", body), 50_000).capTokens()).isEqualTo(1_000);
    }

    @Test
    void headersOverTheCapLeaveAnEmptyBody() throws Exception {
        MessageMinimiser.Minimised m = minimiser(5).minimise(eml("A long enough subject line", "body"), null);
        assertThat(m.email().body()).isEmpty();
        assertThat(m.email().truncated()).isTrue();
    }

    @Test
    void redactionFailureIsNotSwallowed() {
        Redactor failing = segments -> { throw new RedactionException("Presidio HTTP 500", null); };
        MessageMinimiser mm = new MessageMinimiser(new MessageTextExtractor(50_000), failing, 1_000);
        assertThatThrownBy(() -> mm.minimise(eml("s", "b"), null)).isInstanceOf(RedactionException.class);
    }

    @Test
    void capMustBePositive() {
        assertThatThrownBy(() -> new MessageMinimiser(new MessageTextExtractor(10), Redactor.NONE, 0))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
