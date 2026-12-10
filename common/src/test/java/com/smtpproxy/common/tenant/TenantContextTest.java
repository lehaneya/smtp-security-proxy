package com.smtpproxy.common.tenant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class TenantContextTest {

    @AfterEach
    void clearAfterEachTest() {
        TenantContext.clear();
    }

    @Test
    void getReturnsEmptyWhenNotSet() {
        assertThat(TenantContext.get()).isEmpty();
    }

    @Test
    void setAndGetRoundTrip() {
        TenantContext.set("acme");
        assertThat(TenantContext.get()).contains("acme");
    }

    @Test
    void clearRemovesValue() {
        TenantContext.set("acme");
        TenantContext.clear();
        assertThat(TenantContext.get()).isEmpty();
    }

    @Test
    void requireThrowsWhenNotSet() {
        assertThatThrownBy(TenantContext::require).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void setRejectsInvalidId() {
        assertThatThrownBy(() -> TenantContext.set("Bad-Id"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void runAsClearsContextAfter() {
        TenantContext.runAs("acme", () -> assertThat(TenantContext.get()).contains("acme"));
        assertThat(TenantContext.get()).isEmpty();
    }

    @Test
    void runAsRestoresPriorContext() {
        TenantContext.set("outer");
        TenantContext.runAs("inner", () -> assertThat(TenantContext.get()).contains("inner"));
        assertThat(TenantContext.get()).contains("outer");
    }

    @Test
    void runAsClearsEvenOnException() {
        assertThatThrownBy(() -> TenantContext.runAs("acme", () -> { throw new RuntimeException("boom"); }))
                .isInstanceOf(RuntimeException.class)
                .hasMessage("boom");
        assertThat(TenantContext.get()).isEmpty();
    }

    @Test
    void callAsReturnsValue() throws Exception {
        String result = TenantContext.callAs("acme", () -> TenantContext.require());
        assertThat(result).isEqualTo("acme");
        assertThat(TenantContext.get()).isEmpty();
    }

    @Test
    void contextIsThreadLocal() throws Exception {
        TenantContext.set("main_thread");
        AtomicReference<String> seen = new AtomicReference<>("INITIAL");
        Thread other = new Thread(() -> seen.set(TenantContext.get().orElse(null)));
        other.start();
        other.join();
        assertThat(seen.get()).isNull();
        assertThat(TenantContext.get()).contains("main_thread");
    }
}
