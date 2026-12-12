package com.smtpproxy.scan.ai;

import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.MailDirection;
import org.apache.james.mime4j.dom.address.Mailbox;

import java.io.IOException;
import java.io.InputStream;
import java.net.IDN;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Deterministic business email compromise signals (Phase 10g), computed on the proxy before the
 * LLM call and passed to it as {@code features}. Cheap and exact: header comparisons against the
 * tenant's own {@code scanning.ai.bec} context and domains, and keyword classes in the text.
 *
 * <p>Every value is either a boolean, a keyword class, or a name or domain taken from the tenant's
 * configuration or the message headers. Nothing from the body is ever copied into a feature.
 */
public final class BecPreChecks {

    /** Feature keys, as the model sees them. */
    public static final String VIP_SPOOF = "vipDisplayNameSpoof";
    static final String EXTERNAL_SENDER = "externalSender";
    public static final String LOOKALIKE = "lookalikeDomain";
    static final String REPLY_TO_DIFFERS = "replyToDiffers";
    static final String REPLY_TO_FREE_MAIL = "replyToFreeMail";
    static final String FROM_FREE_MAIL = "fromFreeMail";
    static final String PAYMENT_KEYWORDS = "paymentKeywords";
    static final String FINANCE_CONTACT = "senderIsFinanceContact";
    static final String KNOWN_VENDOR = "knownVendorSender";
    static final String BULK = "bulkMail";

    private static final Set<String> FREE_MAIL = loadFreeMail();

    /** Keyword classes. Matched case-insensitively on subject and body; only the class name is reported. */
    private static final Map<String, Pattern> KEYWORDS = keywords();

    private BecPreChecks() {}

    /**
     * @param domains the tenant's own domains, or {@code null}
     * @return features in a stable order; empty when nothing stands out
     */
    public static Map<String, Object> compute(MessageView view, MailDirection direction,
                                              CustomerPolicy.BecContext bec,
                                              CustomerPolicy.DomainsConfig domains) {
        Map<String, Object> features = new LinkedHashMap<>();
        Mailbox from = view.from();
        String fromAddress = from != null ? from.getAddress().toLowerCase(Locale.ROOT) : null;
        String fromDomain = from != null ? domainOf(fromAddress) : null;
        boolean ownDomainsKnown = domains != null && !(domains.inbound().isEmpty() && domains.outbound().isEmpty());
        // null when the tenant's domains aren't set: unknown, so the model isn't told "internal"
        Boolean external = ownDomainsKnown && fromAddress != null ? !domains.owns(fromAddress) : null;

        if (direction == MailDirection.INBOUND) {
            if (external != null) features.put(EXTERNAL_SENDER, external);
            Map<String, Object> spoof = vipSpoof(from, fromAddress, bec, external);
            if (spoof != null) features.put(VIP_SPOOF, spoof);

            List<String> references = new ArrayList<>(bec.knownVendors());
            if (domains != null) {
                domains.inbound().stream().filter(d -> !d.startsWith("*.")).forEach(references::add);
            }
            Map<String, Object> look = lookalike(fromDomain, references);
            Mailbox replyTo = view.replyTo();
            String replyDomain = replyTo != null ? domainOf(replyTo.getAddress().toLowerCase(Locale.ROOT)) : null;
            if (look == null) look = lookalike(replyDomain, references);
            if (look != null) features.put(LOOKALIKE, look);

            if (fromDomain != null && FREE_MAIL.contains(fromDomain)) features.put(FROM_FREE_MAIL, true);
            String vendor = knownVendor(fromDomain, bec.knownVendors());
            if (vendor != null) features.put(KNOWN_VENDOR, vendor);
            if (view.bulk()) features.put(BULK, true);
            if (replyTo != null && fromAddress != null
                    && !replyTo.getAddress().equalsIgnoreCase(fromAddress)) {
                features.put(REPLY_TO_DIFFERS, true);
                if (replyDomain != null && FREE_MAIL.contains(replyDomain)) features.put(REPLY_TO_FREE_MAIL, true);
            }
        }

        List<String> kinds = paymentKeywords(view.subject() + "\n" + view.bodyText());
        if (!kinds.isEmpty()) features.put(PAYMENT_KEYWORDS, kinds);

        // Only meaningful for the tenant's own senders: an external address is never a finance contact.
        boolean ownSender = direction == MailDirection.OUTBOUND || Boolean.FALSE.equals(external);
        if (!bec.financeContacts().isEmpty() && fromAddress != null && ownSender) {
            features.put(FINANCE_CONTACT, bec.financeContacts().contains(fromAddress));
        }
        return features;
    }

    // ---- VIP display-name spoof ----

    private static Map<String, Object> vipSpoof(Mailbox from, String fromAddress,
                                                CustomerPolicy.BecContext bec, Boolean external) {
        if (from == null || from.getName() == null || bec.vips().isEmpty()) return null;
        String display = fold(from.getName());
        if (display.isEmpty()) return null;
        for (CustomerPolicy.BecVip vip : bec.vips()) {
            if (!namesMatch(display, fold(vip.name()))) continue;
            if (vip.addresses().contains(fromAddress)) return null;   // the real person
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("vip", vip.name());
            if (vip.title() != null) m.put("title", vip.title());
            if (external != null) m.put("external", external);
            return m;
        }
        return null;
    }

    /** "dana ruiz" matches "dana ruiz", "ruiz dana" ("Ruiz, Dana"), and "dana ruiz ceo" / "dana ruiz via x". */
    static boolean namesMatch(String display, String vip) {
        if (vip.isEmpty()) return false;
        if (display.equals(vip)) return true;
        String[] parts = vip.split(" ");
        if (parts.length >= 2) {
            String reversed = parts[parts.length - 1] + " " + String.join(" ",
                    java.util.Arrays.copyOf(parts, parts.length - 1));
            if (display.equals(reversed)) return true;
            return (" " + display + " ").contains(" " + vip + " ")
                    || (" " + display + " ").contains(" " + reversed + " ");
        }
        return false;   // a single-word VIP name only matches exactly
    }

    /** Lower case, accents and punctuation removed, whitespace collapsed. */
    static String fold(String name) {
        String s = Normalizer.normalize(name, Normalizer.Form.NFKD).replaceAll("\\p{M}+", "");
        s = s.toLowerCase(Locale.ROOT).replaceAll("[^\\p{L}\\p{N}]+", " ");
        return s.strip();
    }

    /** The known vendor the domain is, or is a subdomain of; {@code null} otherwise. */
    private static String knownVendor(String domain, List<String> vendors) {
        if (domain == null) return null;
        for (String v : vendors) {
            if (domain.equals(v) || domain.endsWith("." + v)) return v;
        }
        return null;
    }

    // ---- Lookalike domains ----

    private static Map<String, Object> lookalike(String domain, List<String> references) {
        if (domain == null) return null;
        String skeleton = skeleton(domain);
        for (String ref : references) {
            if (domain.equals(ref) || domain.endsWith("." + ref)) return null;   // the real one, or its subdomain
        }
        for (String ref : references) {
            String why = null;
            if (skeleton.equals(skeleton(ref))) {
                why = "confusable";
            } else if (domain.startsWith(ref + ".")) {
                why = "prefix";                                  // acme.com.billing-portal.net
            } else {
                int d = distance(domain, ref);
                int allowed = ref.length() >= 10 ? 2 : 1;
                if (d > 0 && d <= allowed) why = "edit-distance-" + d;
            }
            if (why != null) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("domain", domain);
                m.put("resembles", ref);
                m.put("how", why);
                return m;
            }
        }
        return null;
    }

    /** Punycode decoded, confusable letters mapped to one form: {@code rn}→{@code m}, {@code 0}→{@code o} … */
    static String skeleton(String domain) {
        String s;
        try {
            s = IDN.toUnicode(domain, IDN.ALLOW_UNASSIGNED);
        } catch (IllegalArgumentException e) {
            s = domain;
        }
        s = Normalizer.normalize(s, Normalizer.Form.NFKD).replaceAll("\\p{M}+", "").toLowerCase(Locale.ROOT);
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            out.append(switch (c) {
                case '0', 'о', 'ο' -> 'o';      // digit zero, Cyrillic o, Greek omicron
                case '1', 'i', 'í', 'ı', 'і', '|' -> 'l';
                case 'а' -> 'a';
                case 'е' -> 'e';
                case 'р' -> 'p';
                case 'с' -> 'c';
                case 'х' -> 'x';
                case 'у' -> 'y';
                case 'ѕ' -> 's';
                case 'ԁ' -> 'd';
                case '5' -> 's';
                default -> c;
            });
        }
        return out.toString().replace("rn", "m").replace("vv", "w").replace("cl", "d");
    }

    /** Optimal string alignment distance (Damerau–Levenshtein with adjacent transpositions). */
    static int distance(String a, String b) {
        if (Math.abs(a.length() - b.length()) > 2) return 3;
        int[][] d = new int[a.length() + 1][b.length() + 1];
        for (int i = 0; i <= a.length(); i++) d[i][0] = i;
        for (int j = 0; j <= b.length(); j++) d[0][j] = j;
        for (int i = 1; i <= a.length(); i++) {
            for (int j = 1; j <= b.length(); j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                d[i][j] = Math.min(Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1), d[i - 1][j - 1] + cost);
                if (i > 1 && j > 1 && a.charAt(i - 1) == b.charAt(j - 2) && a.charAt(i - 2) == b.charAt(j - 1)) {
                    d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
                }
            }
        }
        return d[a.length()][b.length()];
    }

    // ---- Payment keywords ----

    static List<String> paymentKeywords(String text) {
        List<String> found = new ArrayList<>();
        KEYWORDS.forEach((kind, p) -> {
            if (p.matcher(text).find()) found.add(kind);
        });
        return found;
    }

    private static Map<String, Pattern> keywords() {
        int f = Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE;
        Map<String, Pattern> m = new LinkedHashMap<>();
        m.put("IBAN", Pattern.compile("\\biban\\b|\\b[A-Z]{2}\\d{2}(?: ?[A-Z0-9]{4}){3,7}\\b|<IBAN_CODE>", f));
        m.put("ACCOUNT_OR_ROUTING_NUMBER", Pattern.compile(
                "\\b(?:routing|transit|institution|account|acct|aba|sort)\\s*(?:numbers?|no\\b\\.?|#|code)"
                        + "|\\bswift\\b|\\bbic\\b|<US_BANK_NUMBER>", f));
        m.put("BANK_DETAILS_CHANGE", Pattern.compile(
                "\\b(?:new|updated?|changed?|different|revised)\\s+(?:bank(?:ing)?|account|payment|remittance|"
                        + "direct deposit|wire)\\s+(?:details|information|info|instructions|account)"
                        + "|\\bchange\\s+(?:of|in|to)\\s+(?:our\\s+|my\\s+)?(?:bank(?:ing)?|account|payment|"
                        + "remittance|direct deposit)"
                        + "|\\bupdate\\s+(?:our|my|the)\\s+(?:bank(?:ing)?|payment|direct deposit|payroll)"
                        + "|\\b(?:switched|changed|changing|new)\\s+banks?\\b"
                        + "|\\bdirect\\s+deposit\\s+(?:updated|changed|change|switched)", f));
        m.put("GIFT_CARD", Pattern.compile(
                "\\bgift\\s*-?cards?\\b|\\b(?:itunes|apple|google play|steam|amazon|visa)\\s+(?:gift\\s+)?cards?\\b", f));
        m.put("WIRE_TRANSFER", Pattern.compile(
                "\\bwire\\s+(?:transfers?|payments?|the\\s+(?:funds|money|amount|balance)|funds|money|it|them|this|to|of)\\b"
                        + "|\\ba\\s+wire\\b|\\bwire\\b.{0,40}\\b(?:today|urgent|asap)"
                        + "|\\be-?transfer\\b|\\binterac\\b|\\bbank\\s+transfer\\b|\\bach\\s+(?:transfer|payment)", f));
        m.put("PAYROLL_OR_TAX_FORMS", Pattern.compile(
                "\\bw-?2s?\\b|\\bt4s?\\b|\\bpayroll\\b|\\bdirect\\s+deposit\\b", f));
        return m;
    }

    // ---- helpers ----

    static String domainOf(String address) {
        if (address == null) return null;
        int at = address.lastIndexOf('@');
        if (at < 0 || at == address.length() - 1) return null;
        String d = address.substring(at + 1).toLowerCase(Locale.ROOT);
        return d.endsWith(".") ? d.substring(0, d.length() - 1) : d;
    }

    private static Set<String> loadFreeMail() {
        try (InputStream in = BecPreChecks.class.getResourceAsStream("/ai/free-mail-domains.txt")) {
            if (in == null) throw new IllegalStateException("ai/free-mail-domains.txt missing from the classpath");
            return new String(in.readAllBytes(), StandardCharsets.UTF_8).lines()
                    .map(String::strip).filter(l -> !l.isEmpty() && !l.startsWith("#"))
                    .map(l -> l.toLowerCase(Locale.ROOT)).collect(Collectors.toUnmodifiableSet());
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    static boolean isFreeMail(String domain) {
        return domain != null && FREE_MAIL.contains(domain);
    }
}
