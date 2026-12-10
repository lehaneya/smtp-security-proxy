package com.smtpproxy.ai.minimise;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Redacts with the Presidio analyzer ({@code POST /analyze}): every span of a configured entity
 * type at or above the score threshold becomes {@code <ENTITY_TYPE>}. An email address keeps its
 * domain ({@code <EMAIL_ADDRESS>@gmail.com}): the domain is the phishing and BEC signal, the local
 * part is the personal data. Overlapping spans are merged under the type of the strongest one.
 *
 * <p>The segments are analysed in one call, joined by a blank line; a span is never carried from
 * one segment into the next. Presidio's offsets count code points, not UTF-16 units, and are
 * converted. Like the scan engine, a local pattern adds formatted US SSNs, which Presidio's own
 * recognizer scores low or skips.
 *
 * <p>Any failure throws {@link RedactionException}; no text and no part of Presidio's answer is
 * ever logged or put in an exception.
 */
public class PresidioRedactor implements Redactor {

    static final String SEPARATOR = "\n\n";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Pattern US_SSN = Pattern.compile(
            "\\b(?!000|666|9\\d\\d)\\d{3}-(?!00)\\d{2}-(?!0000)\\d{4}\\b");
    private static final double LOCAL_SSN_SCORE = 0.95;
    private static final Pattern DOMAIN = Pattern.compile("[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?");

    private final URI analyzeUrl;
    private final HttpClient http;
    private final Duration timeout;
    private final Set<String> entities;
    private final double scoreThreshold;

    public PresidioRedactor(String baseUrl, HttpClient http, Duration timeout, List<String> entities,
                            double scoreThreshold) {
        if (baseUrl == null || baseUrl.isBlank()) throw new IllegalArgumentException("Presidio URL is required");
        if (entities.isEmpty()) throw new IllegalArgumentException("no entity types to redact");
        this.analyzeUrl = URI.create(baseUrl.strip().replaceAll("/+$", "") + "/analyze");
        this.http = http;
        this.timeout = timeout;
        this.entities = Set.copyOf(entities);
        this.scoreThreshold = scoreThreshold;
    }

    public static HttpClient defaultClient() {
        return HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(2))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    @Override
    public Result redact(List<String> segments) {
        String text = String.join(SEPARATOR, segments);
        if (text.isBlank()) return new Result(segments, Map.of());

        List<Span> spans = new ArrayList<>(analyze(text));
        Matcher m = US_SSN.matcher(text);
        while (m.find()) spans.add(new Span(m.start(), m.end(), "US_SSN", LOCAL_SSN_SCORE));
        if (!entities.contains("US_SSN")) spans.removeIf(s -> s.type().equals("US_SSN"));

        List<String> out = new ArrayList<>(segments.size());
        Map<String, Integer> counts = new TreeMap<>();
        int offset = 0;
        for (String segment : segments) {
            int segEnd = offset + segment.length();
            List<Span> inSegment = new ArrayList<>();
            for (Span s : spans) {
                int start = Math.max(s.start(), offset), end = Math.min(s.end(), segEnd);
                if (start < end) inSegment.add(new Span(start - offset, end - offset, s.type(), s.score()));
            }
            out.add(apply(segment, merge(inSegment), counts));
            offset = segEnd + SEPARATOR.length();
        }
        return new Result(out, counts);
    }

    private List<Span> analyze(String text) {
        HttpResponse<String> resp;
        try {
            String body = MAPPER.writeValueAsString(new AnalyzeRequest(text, "en",
                    entities.stream().sorted().toList(), scoreThreshold));
            resp = http.send(HttpRequest.newBuilder(analyzeUrl)
                            .timeout(timeout)
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString(body))
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
        } catch (HttpTimeoutException e) {
            throw new RedactionException("Presidio timed out", e);
        } catch (IOException e) {
            throw new RedactionException("Presidio unreachable: " + e.getClass().getSimpleName(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new RedactionException("interrupted", e);
        }
        if (resp.statusCode() != 200) throw new RedactionException("Presidio HTTP " + resp.statusCode(), null);

        JsonNode results;
        try {
            results = MAPPER.readTree(resp.body());
        } catch (IOException e) {
            throw new RedactionException("Presidio answer is not JSON", null);
        }
        if (!results.isArray()) throw new RedactionException("Presidio answer is not an array", null);

        int codePoints = text.codePointCount(0, text.length());
        boolean simple = codePoints == text.length();
        List<Span> spans = new ArrayList<>();
        for (JsonNode r : results) {
            String type = r.path("entity_type").asText("");
            double score = r.path("score").asDouble(0);
            int start = r.path("start").asInt(-1), end = r.path("end").asInt(-1);
            if (!entities.contains(type) || score < scoreThreshold) continue;
            if (start < 0 || end <= start || end > codePoints) {
                throw new RedactionException("Presidio span out of range", null);
            }
            if (!simple) {
                start = text.offsetByCodePoints(0, start);
                end = text.offsetByCodePoints(0, end);
            }
            spans.add(new Span(start, end, type, score));
        }
        return spans;
    }

    /**
     * Which type an overlap keeps: higher score, then longer span, then anything over
     * PHONE_NUMBER, Presidio's catch-all for digit runs (an account number scores 0.4 as both).
     */
    private static final Comparator<Span> STRENGTH = Comparator.comparingDouble(Span::score)
            .thenComparingInt(s -> s.end() - s.start())
            .thenComparing(s -> !s.type().equals("PHONE_NUMBER"));

    /** Sorted, non-overlapping; an overlap takes the strongest type ({@link #STRENGTH}). */
    static List<Span> merge(List<Span> spans) {
        List<Span> sorted = new ArrayList<>(spans);
        sorted.sort(Comparator.comparingInt(Span::start));
        List<Span> merged = new ArrayList<>();
        for (Span s : sorted) {
            if (!merged.isEmpty() && s.start() < merged.getLast().end()) {
                Span prev = merged.removeLast();
                Span winner = STRENGTH.compare(s, prev) > 0 ? s : prev;
                merged.add(new Span(prev.start(), Math.max(prev.end(), s.end()), winner.type(), winner.score()));
            } else {
                merged.add(s);
            }
        }
        return merged;
    }

    private static String apply(String text, List<Span> spans, Map<String, Integer> counts) {
        if (spans.isEmpty()) return text;
        StringBuilder sb = new StringBuilder(text.length());
        int pos = 0;
        for (Span s : spans) {
            sb.append(text, pos, s.start()).append(placeholder(s, text.substring(s.start(), s.end())));
            counts.merge(s.type(), 1, Integer::sum);
            pos = s.end();
        }
        return sb.append(text, pos, text.length()).toString();
    }

    private static String placeholder(Span s, String value) {
        String p = "<" + s.type() + ">";
        if (s.type().equals("EMAIL_ADDRESS")) {
            int at = value.lastIndexOf('@');
            if (at >= 0 && DOMAIN.matcher(value.substring(at + 1)).matches()) return p + value.substring(at);
        }
        return p;
    }

    /** Offsets in UTF-16 units of the text it was found in. */
    record Span(int start, int end, String type, double score) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    private record AnalyzeRequest(String text, String language, List<String> entities,
                                  @JsonProperty("score_threshold") Double scoreThreshold) {}
}
