package com.smtpproxy.management.policy;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PolicyServiceTest {

    @Test
    void ifMatchUsesStrongComparisonOverAList() {
        assertThat(PolicyService.ifMatchSatisfied("\"abc\"", "abc")).isTrue();
        assertThat(PolicyService.ifMatchSatisfied("\"x\", \"abc\"", "abc")).isTrue();
        assertThat(PolicyService.ifMatchSatisfied("*", "abc")).isTrue();
        assertThat(PolicyService.ifMatchSatisfied("\"x\"", "abc")).isFalse();
        assertThat(PolicyService.ifMatchSatisfied("W/\"abc\"", "abc")).isFalse();
        assertThat(PolicyService.ifMatchSatisfied("abc", "abc")).as("unquoted is not an entity tag").isFalse();
    }

    @Test
    void nothingMatchesWhenNoPolicyIsStored() {
        assertThat(PolicyService.ifMatchSatisfied("*", null)).isFalse();
        assertThat(PolicyService.ifMatchSatisfied("\"abc\"", null)).isFalse();
    }
}
