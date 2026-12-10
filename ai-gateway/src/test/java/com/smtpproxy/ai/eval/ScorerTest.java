package com.smtpproxy.ai.eval;

import com.smtpproxy.common.ai.AiCategory;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.smtpproxy.common.ai.AiCategory.*;
import static org.assertj.core.api.Assertions.assertThat;

/** The scorer and the golden set itself, without calling any provider. */
class ScorerTest {

    static final GoldenSet.Thresholds T = new GoldenSet.Thresholds(0.5,
            Map.of(BEC_PAYMENT_FRAUD, new GoldenSet.Limit(0.9, 0.8), BEC_IMPERSONATION, new GoldenSet.Limit(0.5, 0.5)), 0);

    static Scorer.Outcome o(String id, Set<AiCategory> exp, Set<AiCategory> got) {
        return new Scorer.Outcome(id, exp, Set.of(), got, null);
    }

    @Test
    void perfectRunPasses() {
        Scorer.Report r = Scorer.score(List.of(
                o("a", Set.of(BEC_PAYMENT_FRAUD), Set.of(BEC_PAYMENT_FRAUD)),
                o("b", Set.of(BEC_IMPERSONATION), Set.of(BEC_IMPERSONATION)),
                o("c", Set.of(), Set.of())), T);
        assertThat(r.passed()).isTrue();
        assertThat(r.perCategory().get(BEC_PAYMENT_FRAUD)).isEqualTo(new Scorer.Counts(1, 0, 0));
    }

    @Test
    void missesFalsePositivesAndErrorsFail() {
        Scorer.Report r = Scorer.score(List.of(
                o("a", Set.of(BEC_PAYMENT_FRAUD), Set.of()),
                o("b", Set.of(BEC_IMPERSONATION), Set.of(BEC_IMPERSONATION, BEC_PAYMENT_FRAUD)),
                new Scorer.Outcome("c", Set.of(BEC_PAYMENT_FRAUD), Set.of(), Set.of(), "TIMEOUT"),
                o("d", Set.of(), Set.of(BEC_IMPERSONATION))), T);
        assertThat(r.perCategory().get(BEC_PAYMENT_FRAUD)).isEqualTo(new Scorer.Counts(0, 1, 2));
        assertThat(r.falsePositiveControls()).containsExactly("d");
        assertThat(r.errors()).containsExactly("c: TIMEOUT");
        assertThat(r.failures()).anyMatch(f -> f.startsWith("BEC_PAYMENT_FRAUD recall"))
                .anyMatch(f -> f.contains("false-positive control"));
        assertThat(r.passed()).isFalse();
    }

    @Test
    void allowedSecondaryLabelsAreNotFalsePositives() {
        Scorer.Report r = Scorer.score(List.of(
                new Scorer.Outcome("lookalike", Set.of(BEC_PAYMENT_FRAUD), Set.of(BEC_IMPERSONATION),
                        Set.of(BEC_PAYMENT_FRAUD, BEC_IMPERSONATION), null),
                o("ceo", Set.of(BEC_IMPERSONATION), Set.of(BEC_IMPERSONATION))), T);
        assertThat(r.perCategory().get(BEC_IMPERSONATION)).isEqualTo(new Scorer.Counts(1, 0, 0));
        assertThat(r.passed()).isTrue();
    }

    @Test
    void goldenSetLoadsAndCoversEveryScoredCategory() throws Exception {
        GoldenSet g = GoldenSet.load();
        assertThat(g.samples()).hasSizeGreaterThanOrEqualTo(12);
        for (AiCategory c : g.thresholds().categories().keySet()) {
            assertThat(g.samples()).as("a sample expecting " + c).anyMatch(s -> s.expected().contains(c));
        }
        assertThat(g.samples()).as("false-positive controls").anyMatch(s -> s.expected().isEmpty());
        for (GoldenSet.Sample s : g.samples()) {
            assertThat(s.checks()).as(s.id()).containsAll(s.expected()).containsAll(s.allowed());
            assertThat(s.allowed()).as(s.id() + ": allowed overlaps expected").noneMatch(s.expected()::contains);
            if (s.expected().isEmpty()) assertThat(s.allowed()).as(s.id() + ": a control allows nothing").isEmpty();
            assertThat(s.checks()).as(s.id()).allMatch(c -> c.direction() == s.direction());
        }
    }
}
