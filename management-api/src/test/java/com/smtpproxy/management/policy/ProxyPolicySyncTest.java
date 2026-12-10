package com.smtpproxy.management.policy;

import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.PreparedStatementSetter;

import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** Phase 9e: which polls are written. */
class ProxyPolicySyncTest {

    private static final String A = "a".repeat(64);
    private static final String B = "b".repeat(64);

    /** Counts upserts instead of running them. */
    static class CountingJdbc extends JdbcTemplate {
        final AtomicInteger upserts = new AtomicInteger();
        volatile boolean fail;
        @Override public int update(String sql, PreparedStatementSetter pss) {
            if (fail) throw new IllegalStateException("db down");
            upserts.incrementAndGet();
            return 1;
        }
        @Override public int update(String sql, Object... args) { return 0; }
    }

    @Test
    void unchangedPollsAreWrittenOncePerTouchInterval() {
        CountingJdbc jdbc = new CountingJdbc();
        ProxyPolicySync sync = new ProxyPolicySync(jdbc, versions(), Duration.ofHours(1));
        CustomerPolicyEntity v2 = policy(2, B);

        sync.observe("acme", null, v2, 200);           // handed v2: written
        sync.observe("acme", null, v2, 200);           // same again: skipped
        assertThat(jdbc.upserts).hasValue(1);
        sync.observe("acme", "\"" + B + "\"", v2, 304); // now applied: written
        sync.observe("acme", "\"" + B + "\"", v2, 304);
        sync.observe("acme", "\"" + B + "\"", v2, 304);
        assertThat(jdbc.upserts).hasValue(2);
        sync.observe("acme", "\"" + B + "\"", policy(3, A), 200);   // v3 handed: written
        assertThat(jdbc.upserts).hasValue(3);
        sync.observe("globex", "\"" + B + "\"", v2, 304);          // another tenant: its own state
        assertThat(jdbc.upserts).hasValue(4);

        ProxyPolicySync always = new ProxyPolicySync(jdbc, versions(), Duration.ZERO);
        always.observe("acme", "\"" + B + "\"", v2, 304);
        always.observe("acme", "\"" + B + "\"", v2, 304);
        assertThat(jdbc.upserts).hasValue(6);
    }

    @Test
    void aFailedWriteNeverFailsThePollAndIsRetried() {
        CountingJdbc jdbc = new CountingJdbc();
        ProxyPolicySync sync = new ProxyPolicySync(jdbc, versions(), Duration.ofHours(1));
        jdbc.fail = true;
        sync.observe("acme", "\"" + A + "\"", policy(1, A), 304);   // swallowed
        jdbc.fail = false;
        sync.observe("acme", "\"" + A + "\"", policy(1, A), 304);   // not remembered as written
        assertThat(jdbc.upserts).hasValue(1);
    }

    @Test
    void onlyOneStrongTagInOurFormatCountsAsHeld() {
        assertThat(ProxyPolicySync.heldEtag("\"" + A + "\"")).isEqualTo(A);
        assertThat(ProxyPolicySync.heldEtag(" \"" + A + "\" ")).isEqualTo(A);
        assertThat(ProxyPolicySync.heldEtag(null)).isNull();
        assertThat(ProxyPolicySync.heldEtag("*")).isNull();
        assertThat(ProxyPolicySync.heldEtag("W/\"" + A + "\"")).isNull();
        assertThat(ProxyPolicySync.heldEtag("\"" + A + "\", \"" + B + "\"")).isNull();
        assertThat(ProxyPolicySync.heldEtag("\"" + A.toUpperCase() + "\"")).isNull();
        assertThat(ProxyPolicySync.heldEtag("\"abc\"")).isNull();
    }

    private static CustomerPolicyVersionRepository versions() {
        CustomerPolicyVersionRepository r = mock(CustomerPolicyVersionRepository.class);
        when(r.findFirstByCustomerIdAndEtagOrderByVersionDesc(anyString(), anyString())).thenReturn(Optional.empty());
        return r;
    }

    private static CustomerPolicyEntity policy(long version, String etag) {
        CustomerPolicyEntity p = new CustomerPolicyEntity();
        p.setVersion(version);
        p.setEtag(etag);
        return p;
    }
}
