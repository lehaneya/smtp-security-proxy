package com.smtpproxy.scan.ai;

import java.math.BigInteger;
import java.util.List;
import java.util.Locale;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Short fingerprints of the bank details a message carries, for the sender history (#96): enough
 * to tell that a vendor's account changed, too little to be an account number.
 *
 * <p>A fingerprint is the kind, the IBAN's country, and the last four characters:
 * {@code IBAN:GB:5678}, {@code ACCT:4321}, {@code ROUTING:0021}, {@code SORT:3456}. Two different
 * accounts can share one (same last four), which only means a change goes unnoticed; a full
 * number is never stored or sent.
 */
public final class PaymentDetails {

    /** At most this many fingerprints per message. */
    static final int MAX = 10;

    private static final Pattern IBAN = Pattern.compile(
            "\\b([A-Z]{2}\\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?)\\b");
    private static final Pattern ACCOUNT = Pattern.compile(
            "\\b(?:account|acct|a/c)\\s*(?:number|num|no\\.?|#)?\\s*[:#.]?\\s*(\\d[\\d -]{2,22}\\d)\\b",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern ROUTING = Pattern.compile(
            "\\b(?:routing|aba|transit)\\s*(?:number|num|no\\.?|#)?\\s*[:#.]?\\s*(\\d{9}|\\d{5}-?\\d{3})\\b",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern SORT_CODE = Pattern.compile(
            "\\bsort\\s*code\\s*[:#.]?\\s*(\\d{2}[- ]?\\d{2}[- ]?\\d{2})\\b", Pattern.CASE_INSENSITIVE);

    private PaymentDetails() {}

    /** Fingerprints found in the text, sorted, at most {@link #MAX}. */
    public static List<String> fingerprints(String text) {
        TreeSet<String> out = new TreeSet<>();
        if (text == null || text.isEmpty()) return List.of();
        Matcher m = IBAN.matcher(text);
        while (m.find()) {
            String iban = m.group(1).replace(" ", "");
            if (iban.length() >= 15 && iban.length() <= 34 && ibanChecksumOk(iban)) {
                out.add("IBAN:" + iban.substring(0, 2) + ":" + last4(iban));
            }
        }
        digits(out, ACCOUNT, text, "ACCT", 4, 17);
        digits(out, ROUTING, text, "ROUTING", 8, 9);
        digits(out, SORT_CODE, text, "SORT", 6, 6);
        return out.stream().limit(MAX).toList();
    }

    private static void digits(TreeSet<String> out, Pattern p, String text, String kind, int min, int max) {
        Matcher m = p.matcher(text);
        while (m.find()) {
            String d = m.group(1).replaceAll("\\D", "");
            if (d.length() >= min && d.length() <= max) out.add(kind + ":" + last4(d));
        }
    }

    private static String last4(String s) {
        return s.substring(s.length() - 4).toUpperCase(Locale.ROOT);
    }

    /** ISO 13616 mod-97 check: rejects most strings that only look like an IBAN. */
    static boolean ibanChecksumOk(String iban) {
        String rearranged = iban.substring(4) + iban.substring(0, 4);
        StringBuilder num = new StringBuilder(rearranged.length() * 2);
        for (char c : rearranged.toCharArray()) {
            if (Character.isDigit(c)) num.append(c);
            else if (c >= 'A' && c <= 'Z') num.append(c - 'A' + 10);
            else return false;
        }
        return new BigInteger(num.toString()).mod(BigInteger.valueOf(97)).intValue() == 1;
    }
}
