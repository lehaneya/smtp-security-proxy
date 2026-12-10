package com.smtpproxy.ai.minimise;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import static com.github.tomakehurst.wiremock.client.WireMock.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test plan AI-07: Presidio spans become typed placeholders; any analyzer failure stops the call.
 * The answers below are shaped like Presidio 2.2.362's (offsets in code points).
 */
class PresidioRedactorTest {

    static final WireMockServer wm = start();
    static final ObjectMapper M = new ObjectMapper();
    static final List<String> ENTITIES = List.of("CREDIT_CARD", "EMAIL_ADDRESS", "IBAN_CODE", "PHONE_NUMBER",
            "US_BANK_NUMBER", "US_SSN");

    static WireMockServer start() {
        WireMockServer s = new WireMockServer(WireMockConfiguration.options().dynamicPort());
        s.start();
        return s;
    }

    @AfterAll static void stop() { wm.stop(); }

    @BeforeEach void reset() { wm.resetAll(); }

    PresidioRedactor redactor() {
        return new PresidioRedactor(wm.baseUrl() + "/", PresidioRedactor.defaultClient(), Duration.ofSeconds(2),
                ENTITIES, 0.4);
    }

    static String span(String type, int start, int end, double score) {
        return "{\"entity_type\":\"%s\",\"start\":%d,\"end\":%d,\"score\":%s,\"analysis_explanation\":null}"
                .formatted(type, start, end, score);
    }

    static void answer(String... spans) {
        wm.stubFor(post("/analyze").willReturn(okJson("[" + String.join(",", spans) + "]")));
    }

    static int cp(String text, String needle) {
        int i = text.indexOf(needle);
        return text.codePointCount(0, i);
    }

    @Test
    void spansBecomeTypedPlaceholdersAndEmailKeepsItsDomain() throws Exception {
        String subject = "New bank details";
        String body = "Use IBAN GB82 WEST 1234 5698 7654 32 from today. Card 4111 1111 1111 1111. "
                + "Write to dana.ruiz.ceo@gmail.com or call +1 (415) 555-0134. Invoice 20231187.";
        String text = subject + "\n\n" + body;
        int o = subject.length() + 2;
        answer(span("IBAN_CODE", o + body.indexOf("GB82"), o + body.indexOf(" from"), 1.0),
                span("CREDIT_CARD", o + body.indexOf("4111"), o + body.indexOf(". Write"), 1.0),
                span("EMAIL_ADDRESS", o + body.indexOf("dana"), o + body.indexOf(" or call"), 1.0),
                span("URL", o + body.indexOf("gmail"), o + body.indexOf(" or call"), 0.5),          // not configured
                span("PHONE_NUMBER", o + body.indexOf("+1"), o + body.indexOf(". Invoice"), 0.4),
                span("US_BANK_NUMBER", o + body.indexOf("20231187"), o + body.length() - 1, 0.05)); // under 0.4

        Redactor.Result r = redactor().redact(List.of(subject, body));

        assertThat(r.segments().get(0)).isEqualTo(subject);
        assertThat(r.segments().get(1)).isEqualTo("Use IBAN <IBAN_CODE> from today. Card <CREDIT_CARD>. "
                + "Write to <EMAIL_ADDRESS>@gmail.com or call <PHONE_NUMBER>. Invoice 20231187.");
        assertThat(r.counts()).containsExactlyInAnyOrderEntriesOf(Map.of(
                "IBAN_CODE", 1, "CREDIT_CARD", 1, "EMAIL_ADDRESS", 1, "PHONE_NUMBER", 1));
        assertThat(r.total()).isEqualTo(4);

        JsonNode sent = M.readTree(wm.findAll(postRequestedFor(urlEqualTo("/analyze"))).getFirst().getBodyAsString());
        assertThat(sent.path("text").asText()).isEqualTo(text);
        assertThat(sent.path("language").asText()).isEqualTo("en");
        assertThat(sent.path("score_threshold").asDouble()).isEqualTo(0.4);
        assertThat(M.convertValue(sent.path("entities"), List.class)).containsExactlyElementsOf(
                ENTITIES.stream().sorted().toList());
    }

    @Test
    void codePointOffsetsAreConvertedForEmojiAndAstralText() {
        String body = "😀😀 mail a@b.example and 𝒳 card 4111 1111 1111 1111";
        answer(span("EMAIL_ADDRESS", cp(body, "a@b"), cp(body, " and"), 1.0),
                span("CREDIT_CARD", cp(body, "4111"), body.codePointCount(0, body.length()), 1.0));
        Redactor.Result r = redactor().redact(List.of(body));
        assertThat(r.segments().getFirst()).isEqualTo("😀😀 mail <EMAIL_ADDRESS>@b.example and 𝒳 card <CREDIT_CARD>");
    }

    @Test
    void subjectIsRedactedAndSpansNeverCrossSegments() {
        String subject = "SSN 123-45-6789";       // Presidio skips this one; the local pattern doesn't
        String body = "Account 4839201174 please";
        int o = subject.length() + 2;
        // A span that starts in the subject and runs into the body is cut at the segment edge.
        answer(span("US_BANK_NUMBER", o + 8, o + 18, 0.4), span("PHONE_NUMBER", subject.length() - 4, o + 3, 0.4));
        Redactor.Result r = redactor().redact(List.of(subject, body));
        assertThat(r.segments().get(0)).isEqualTo("SSN <US_SSN>");
        assertThat(r.segments().get(1)).isEqualTo("<PHONE_NUMBER>ount <US_BANK_NUMBER> please");
    }

    @Test
    void overlapsMergeUnderTheStrongestType() {
        List<PresidioRedactor.Span> merged = PresidioRedactor.merge(List.of(
                new PresidioRedactor.Span(10, 19, "PHONE_NUMBER", 0.4),
                new PresidioRedactor.Span(10, 19, "US_BANK_NUMBER", 0.05),
                new PresidioRedactor.Span(15, 25, "IBAN_CODE", 1.0),
                new PresidioRedactor.Span(30, 35, "US_SSN", 0.95)));
        assertThat(merged).containsExactly(
                new PresidioRedactor.Span(10, 25, "IBAN_CODE", 1.0),
                new PresidioRedactor.Span(30, 35, "US_SSN", 0.95));
        // Presidio scores an account number 0.4 as both; the specific type wins the tie, either order.
        assertThat(PresidioRedactor.merge(List.of(
                new PresidioRedactor.Span(0, 10, "PHONE_NUMBER", 0.4),
                new PresidioRedactor.Span(0, 10, "US_BANK_NUMBER", 0.4)))).extracting(PresidioRedactor.Span::type)
                .containsExactly("US_BANK_NUMBER");
        assertThat(PresidioRedactor.merge(List.of(
                new PresidioRedactor.Span(0, 10, "US_BANK_NUMBER", 0.4),
                new PresidioRedactor.Span(0, 10, "PHONE_NUMBER", 0.4)))).extracting(PresidioRedactor.Span::type)
                .containsExactly("US_BANK_NUMBER");
    }

    @Test
    void blankTextIsNotSent() {
        Redactor.Result r = redactor().redact(List.of("", " "));
        assertThat(r.segments()).containsExactly("", " ");
        wm.verify(0, postRequestedFor(urlEqualTo("/analyze")));
    }

    @Test
    void everyFailureStopsTheCallWithoutText() {
        String secret = "card 4111 1111 1111 1111";
        wm.stubFor(post("/analyze").willReturn(aResponse().withStatus(500).withBody(secret)));
        assertThatThrownBy(() -> redactor().redact(List.of(secret)))
                .isInstanceOf(RedactionException.class).hasMessage("Presidio HTTP 500");

        wm.stubFor(post("/analyze").willReturn(okJson("{\"not\":\"an array\"}")));
        assertThatThrownBy(() -> redactor().redact(List.of(secret))).isInstanceOf(RedactionException.class);

        wm.stubFor(post("/analyze").willReturn(aResponse().withStatus(200).withBody(secret)));
        assertThatThrownBy(() -> redactor().redact(List.of(secret)))
                .isInstanceOf(RedactionException.class).message().doesNotContain("4111");

        answer(span("CREDIT_CARD", 5, 500, 1.0));
        assertThatThrownBy(() -> redactor().redact(List.of(secret))).isInstanceOf(RedactionException.class);

        wm.stubFor(post("/analyze").willReturn(okJson("[]").withFixedDelay(3_000)));
        assertThatThrownBy(() -> redactor().redact(List.of(secret)))
                .isInstanceOf(RedactionException.class).hasMessage("Presidio timed out");

        PresidioRedactor down = new PresidioRedactor("http://127.0.0.1:1", PresidioRedactor.defaultClient(),
                Duration.ofSeconds(2), ENTITIES, 0.4);
        assertThatThrownBy(() -> down.redact(List.of(secret))).isInstanceOf(RedactionException.class);
    }
}
