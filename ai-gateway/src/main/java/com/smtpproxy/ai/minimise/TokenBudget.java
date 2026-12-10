package com.smtpproxy.ai.minimise;

/**
 * A provider-neutral, deliberately pessimistic token estimate: one token per three ASCII
 * characters (English prose runs nearer four, code nearer three) and one per non-ASCII code point
 * (CJK and other scripts run close to that). Over-estimating only cuts a body a little early;
 * under-estimating would let a message cost more than the operator's cap.
 */
public final class TokenBudget {

    private TokenBudget() {}

    public static int estimate(String s) {
        if (s == null || s.isEmpty()) return 0;
        long ascii = 0, other = 0;
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            if (cp < 0x80) ascii++; else other++;
            i += Character.charCount(cp);
        }
        return (int) Math.min(Integer.MAX_VALUE, (ascii + 2) / 3 + other);
    }

    /**
     * The longest prefix of {@code s} whose estimate is within {@code tokens}, ending at whitespace
     * when there is some in the last 200 characters, so words (and most numbers) aren't split.
     */
    public static String cut(String s, int tokens) {
        if (tokens <= 0) return "";
        if (estimate(s) <= tokens) return s;
        long ascii = 0, other = 0;
        int end = 0;
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            if (cp < 0x80) ascii++; else other++;
            if ((ascii + 2) / 3 + other > tokens) break;
            i += Character.charCount(cp);
            end = i;
        }
        for (int j = end; j > 0 && j > end - 200; j--) {
            if (Character.isWhitespace(s.charAt(j - 1))) return s.substring(0, j).stripTrailing();
        }
        return s.substring(0, end);
    }
}
