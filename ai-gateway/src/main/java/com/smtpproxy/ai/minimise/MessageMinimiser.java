package com.smtpproxy.ai.minimise;

import com.smtpproxy.ai.extract.ExtractedMessage;
import com.smtpproxy.ai.extract.MessageTextExtractor;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Data minimisation (10b), in the gateway so an older proxy can't skip a step:
 * <ol>
 *   <li>text only: selected headers and one text body ({@link MessageTextExtractor});</li>
 *   <li>token cap: the body is cut so headers plus body fit the input-token budget;</li>
 *   <li>PII redaction of the subject and body ({@link Redactor}).</li>
 * </ol>
 * The body is redacted with a margin past the cut and cut to size afterwards, so a card or account
 * number that straddles the cut is redacted whole rather than left half-visible. Address headers
 * (From, Reply-To, To, Cc) are kept: who is writing to whom is what impersonation checks judge.
 */
public class MessageMinimiser {

    /** Tokens of body redacted past the cut, so PII at the cut is seen whole. */
    static final int REDACTION_MARGIN_TOKENS = 128;

    private final MessageTextExtractor extractor;
    private final Redactor redactor;
    private final int maxInputTokens;

    public MessageMinimiser(MessageTextExtractor extractor, Redactor redactor, int maxInputTokens) {
        if (maxInputTokens <= 0) throw new IllegalArgumentException("AI_MAX_INPUT_TOKENS must be positive");
        this.extractor = extractor;
        this.redactor = redactor;
        this.maxInputTokens = maxInputTokens;
    }

    public int maxInputTokens() {
        return maxInputTokens;
    }

    /**
     * @param requestedMaxTokens the tenant's tighter cap, or null; never raises the operator's
     * @throws IOException        the message can't be parsed
     * @throws RedactionException the analyzer failed: nothing may be sent
     */
    public Minimised minimise(byte[] raw, Integer requestedMaxTokens) throws IOException {
        int cap = requestedMaxTokens == null ? maxInputTokens : Math.min(maxInputTokens, requestedMaxTokens);
        ExtractedMessage email = extractor.extract(raw);

        int bodyBudget = cap - headerTokens(email.headers());
        String body = email.body();
        String pre = TokenBudget.cut(body, bodyBudget <= 0 ? 0 : bodyBudget + REDACTION_MARGIN_TOKENS);

        String subject = email.headers().get("Subject");
        List<String> segments = new ArrayList<>(2);
        if (subject != null) segments.add(subject);
        segments.add(pre);
        Redactor.Result r = redactor.redact(segments);

        Map<String, String> headers = new LinkedHashMap<>(email.headers());
        if (subject != null) headers.put("Subject", r.segments().getFirst());
        String redactedBody = r.segments().getLast();
        String finalBody = TokenBudget.cut(redactedBody, cap - headerTokens(headers));

        boolean truncated = email.truncated() || pre.length() < body.length()
                || finalBody.length() < redactedBody.length();
        ExtractedMessage out = new ExtractedMessage(headers, finalBody, truncated);
        return new Minimised(out, r.counts(), cap, headerTokens(headers) + TokenBudget.estimate(finalBody));
    }

    static int headerTokens(Map<String, String> headers) {
        int t = 0;
        for (Map.Entry<String, String> h : headers.entrySet()) {
            t += TokenBudget.estimate(h.getKey() + ": " + h.getValue() + "\n");
        }
        return t;
    }

    /**
     * @param email           what reaches the prompt
     * @param redactions      placeholders per entity type
     * @param capTokens       the cap that applied
     * @param estimatedTokens estimate for headers plus body
     */
    public record Minimised(ExtractedMessage email, Map<String, Integer> redactions, int capTokens,
                            int estimatedTokens) {
        public Minimised {
            redactions = Map.copyOf(redactions);
        }
    }
}
