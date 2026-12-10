package com.smtpproxy.common.tenant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class TenantIdsTest {

    @ParameterizedTest
    @ValueSource(strings = {"acme", "acme_corp", "a1", "a_1_b", "tenant"})
    void validateAcceptsLegalIds(String id) {
        TenantIds.validate(id);
    }

    @Test
    void validateAcceptsMaxLengthId() {
        // [a-z] then 62 chars [a-z0-9_] = 63 chars total
        String id = "z" + "0".repeat(62);
        TenantIds.validate(id);
    }

    @Test
    void validateRejectsTooLongId() {
        String id = "z" + "0".repeat(63);
        assertThatThrownBy(() -> TenantIds.validate(id))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @ParameterizedTest
    @MethodSource("illegalIds")
    void validateRejectsIllegalIds(String id) {
        assertThatThrownBy(() -> TenantIds.validate(id))
                .isInstanceOf(IllegalArgumentException.class);
    }

    static Stream<String> illegalIds() {
        return Stream.of(
                null,
                "",
                "A",
                "ACME",
                "1abc",
                "_abc",
                "acme-corp",
                "acme.corp",
                "acme corp",
                "a; DROP SCHEMA public;");
    }

    @Test
    void schemaNamePrefixesCustomerId() {
        assertThat(TenantIds.schemaName("acme")).isEqualTo("tenant_acme");
    }

    @Test
    void schemaNameRejectsInvalidId() {
        assertThatThrownBy(() -> TenantIds.schemaName("Acme"))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
