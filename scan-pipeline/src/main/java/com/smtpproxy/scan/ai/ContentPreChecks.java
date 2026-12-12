package com.smtpproxy.scan.ai;

import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.MailDirection;

import java.text.Normalizer;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The 10c deterministic pre-checks, next to the BEC ones ({@link BecPreChecks}):
 * <ul>
 *   <li>outbound: which of the tenant's {@code proprietaryTerms} and {@code forbiddenPhrases}
 *       appear in the subject or body (whole words, case and accents ignored);</li>
 *   <li>inbound: SPF, DKIM and DMARC results from an {@code Authentication-Results} field, but only
 *       one added by a server the operator trusts ({@code AI_TRUSTED_AUTHSERV_IDS}). Anyone can
 *       write that header into a message; as the MX, nothing upstream of the proxy adds a real one
 *       unless the operator says so.</li>
 * </ul>
 * Matched terms and phrases are reported as the tenant wrote them in its policy, never as they
 * appear in the message.
 */
public final class ContentPreChecks {

    static final String PROPRIETARY_TERMS = "proprietaryTermsFound";
    static final String FORBIDDEN_PHRASES = "forbiddenPhrasesFound";
    static final String AUTH_RESULTS = "authResults";

    private static final Pattern METHOD = Pattern.compile("(?i)\\b(spf|dkim|dmarc)\\s*=\\s*([a-z]+)");

    private ContentPreChecks() {}

    public static Map<String, Object> compute(MessageView view, MailDirection direction,
                                              CustomerPolicy.AiConfig ai, Set<String> trustedAuthservIds) {
        Map<String, Object> features = new LinkedHashMap<>();
        if (direction == MailDirection.OUTBOUND) {
            String text = fold(view.subject() + "\n" + view.bodyText());
            List<String> terms = found(text, ai.proprietaryTerms());
            if (!terms.isEmpty()) features.put(PROPRIETARY_TERMS, terms);
            List<String> phrases = found(text, ai.forbiddenPhrases());
            if (!phrases.isEmpty()) features.put(FORBIDDEN_PHRASES, phrases);
        } else if (direction == MailDirection.INBOUND) {
            Map<String, String> auth = authResults(view.authenticationResults(), trustedAuthservIds);
            if (!auth.isEmpty()) features.put(AUTH_RESULTS, auth);
        }
        return features;
    }

    /** The entries found in {@code foldedText} as whole words, in the policy's order. */
    static List<String> found(String foldedText, List<String> entries) {
        List<String> out = new ArrayList<>();
        for (String entry : entries) {
            String needle = fold(entry);
            if (needle.isEmpty()) continue;
            // Word boundaries only where the entry itself starts or ends with a letter or digit,
            // so "falcon-core" doesn't match "falcon-cores" but "!!!" matches "wow!!!".
            String before = Character.isLetterOrDigit(needle.codePointAt(0)) ? "(?<![\\p{L}\\p{N}])" : "";
            String after = Character.isLetterOrDigit(needle.codePointBefore(needle.length()))
                    ? "(?![\\p{L}\\p{N}])" : "";
            Pattern p = Pattern.compile(before + Pattern.quote(needle) + after);
            if (p.matcher(foldedText).find()) out.add(entry);
        }
        return out;
    }

    /** Lower case, accents removed, runs of whitespace as one space. */
    static String fold(String s) {
        String t = Normalizer.normalize(s, Normalizer.Form.NFKD).replaceAll("\\p{M}+", "");
        return t.toLowerCase(Locale.ROOT).replaceAll("\\s+", " ");
    }

    /**
     * SPF, DKIM and DMARC results from the topmost field whose authserv-id is trusted. A method
     * that appears more than once keeps its best result ({@code pass} wins), as one passing DKIM
     * signature is enough. Empty when nothing is trusted.
     */
    static Map<String, String> authResults(List<String> fields, Set<String> trusted) {
        Map<String, String> out = new LinkedHashMap<>();
        if (trusted == null || trusted.isEmpty()) return out;
        for (String field : fields) {
            int semi = field.indexOf(';');
            String head = (semi < 0 ? field : field.substring(0, semi)).strip();
            String authservId = head.split("\\s+")[0].toLowerCase(Locale.ROOT);
            if (!trusted.contains(authservId)) continue;
            if (semi < 0) return out;   // "authserv-id; none"-less field: nothing to read
            Matcher m = METHOD.matcher(field.substring(semi + 1).replaceAll("\\([^)]*\\)", " "));
            while (m.find()) {
                String method = m.group(1).toLowerCase(Locale.ROOT);
                String result = m.group(2).toLowerCase(Locale.ROOT);
                out.merge(method, result, (a, b) -> a.equals("pass") ? a : b.equals("pass") ? b : a);
            }
            return out;   // only the topmost trusted field counts
        }
        return out;
    }
}
