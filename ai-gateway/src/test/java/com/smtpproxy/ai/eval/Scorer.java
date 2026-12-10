package com.smtpproxy.ai.eval;

import com.smtpproxy.common.ai.AiCategory;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Per-category precision and recall over the golden set, plus the false-positive controls
 * (samples expecting nothing that got a finding). A category in a sample's {@code allowed} list
 * is a defensible secondary label: reporting it is neither a hit nor a false positive. A sample whose call failed counts as a miss
 * for every expected category: a provider that errors can't pass by staying silent.
 */
public final class Scorer {

    /** {@code allowed}: secondary categories that are defensible for the sample, scored neither way. */
    public record Outcome(String sampleId, Set<AiCategory> expected, Set<AiCategory> allowed,
                          Set<AiCategory> predicted, String error) {}

    public record Counts(int tp, int fp, int fn) {
        public double precision() { return tp + fp == 0 ? 1.0 : (double) tp / (tp + fp); }
        public double recall() { return tp + fn == 0 ? 1.0 : (double) tp / (tp + fn); }
    }

    public record Report(Map<AiCategory, Counts> perCategory, List<String> falsePositiveControls,
                         List<String> errors, List<String> failures) {
        public boolean passed() { return failures.isEmpty(); }
    }

    private Scorer() {}

    public static Report score(List<Outcome> outcomes, GoldenSet.Thresholds thresholds) {
        Map<AiCategory, int[]> c = new EnumMap<>(AiCategory.class);
        thresholds.categories().keySet().forEach(k -> c.put(k, new int[3]));
        List<String> fpControls = new ArrayList<>();
        List<String> errors = new ArrayList<>();
        for (Outcome o : outcomes) {
            if (o.error() != null) errors.add(o.sampleId() + ": " + o.error());
            if (o.expected().isEmpty() && !o.predicted().isEmpty()) fpControls.add(o.sampleId());
            for (AiCategory cat : c.keySet()) {
                boolean exp = o.expected().contains(cat);
                boolean got = o.predicted().contains(cat);
                if (!exp && o.allowed().contains(cat)) continue;
                if (exp && got) c.get(cat)[0]++;
                else if (!exp && got) c.get(cat)[1]++;
                else if (exp) c.get(cat)[2]++;
            }
        }
        Map<AiCategory, Counts> per = new EnumMap<>(AiCategory.class);
        List<String> failures = new ArrayList<>();
        c.forEach((cat, n) -> {
            Counts counts = new Counts(n[0], n[1], n[2]);
            per.put(cat, counts);
            GoldenSet.Limit lim = thresholds.categories().get(cat);
            if (counts.precision() < lim.precision()) {
                failures.add(cat + " precision " + fmt(counts.precision()) + " < " + lim.precision());
            }
            if (counts.recall() < lim.recall()) {
                failures.add(cat + " recall " + fmt(counts.recall()) + " < " + lim.recall());
            }
        });
        if (fpControls.size() > thresholds.maxFalsePositiveControls()) {
            failures.add(fpControls.size() + " false-positive control(s) flagged: " + fpControls);
        }
        return new Report(per, fpControls, errors, failures);
    }

    static String fmt(double d) {
        return String.format("%.2f", d);
    }
}
