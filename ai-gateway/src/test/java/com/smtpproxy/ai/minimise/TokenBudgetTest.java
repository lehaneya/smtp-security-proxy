package com.smtpproxy.ai.minimise;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** Test plan AI-08: the token estimate is pessimistic and the cut respects it. */
class TokenBudgetTest {

    @Test
    void estimateIsPessimistic() {
        assertThat(TokenBudget.estimate("")).isZero();
        assertThat(TokenBudget.estimate(null)).isZero();
        assertThat(TokenBudget.estimate("abc")).isEqualTo(1);
        assertThat(TokenBudget.estimate("abcd")).isEqualTo(2);
        assertThat(TokenBudget.estimate("x".repeat(3000))).isEqualTo(1000);
        assertThat(TokenBudget.estimate("日本語")).isEqualTo(3);           // one per non-ASCII code point
        assertThat(TokenBudget.estimate("😀")).isEqualTo(1);             // a surrogate pair is one code point
    }

    @Test
    void cutFitsTheBudgetAtAWordBoundary() {
        String s = "alpha beta gamma delta epsilon zeta eta theta";
        String cut = TokenBudget.cut(s, 5);
        assertThat(TokenBudget.estimate(cut)).isLessThanOrEqualTo(5);
        assertThat(s).startsWith(cut);
        assertThat(cut).isEqualTo("alpha beta");      // 13 ASCII chars fit 5 tokens; "gamma" would not
        assertThat(TokenBudget.cut(s, 1_000)).isSameAs(s);
        assertThat(TokenBudget.cut(s, 0)).isEmpty();
    }

    @Test
    void cutWithoutWhitespaceStopsAtTheBudget() {
        String cut = TokenBudget.cut("x".repeat(10_000), 100);
        assertThat(cut).hasSize(300);
    }

    @Test
    void cutNeverSplitsASurrogatePair() {
        String cut = TokenBudget.cut("😀".repeat(50), 7);
        assertThat(cut).isEqualTo("😀".repeat(7));
    }
}
