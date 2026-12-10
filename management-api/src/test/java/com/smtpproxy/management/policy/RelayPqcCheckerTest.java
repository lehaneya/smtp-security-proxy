package com.smtpproxy.management.policy;

import com.smtpproxy.common.tls.TlsInfo;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLHandshakeException;
import java.io.IOException;
import java.net.ConnectException;
import java.net.UnknownHostException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RelayPqcCheckerTest {

    private static final TlsInfo HYBRID = new TlsInfo("TLSv1.3", "TLS_AES_128_GCM_SHA256", "X25519MLKEM768");
    private static final TlsInfo CLASSICAL = new TlsInfo("TLSv1.3", "TLS_AES_128_GCM_SHA256", "x25519");

    private final List<String> calls = new ArrayList<>();

    private RelayPqcChecker checker(boolean allowPrivate, RelayPqcChecker.Prober prober) {
        return new RelayPqcChecker((ehlo, h, p, pqc) -> {
            calls.add(ehlo + " " + h + ":" + p + (pqc ? " pqc" : " classical"));
            return prober.handshake(ehlo, h, p, pqc);
        }, "fallback.example", allowPrivate, Duration.ZERO, Clock.systemUTC());
    }

    @Test
    void hybridHostIsReady() {
        var r = checker(true, (ehlo, h, p, pqc) -> HYBRID).check("acme", "mail.acme.example", "mx.acme.example", null);
        assertThat(r.postQuantum()).isTrue();
        assertThat(r.port()).isEqualTo(25);
        assertThat(r.namedGroup()).isEqualTo("X25519MLKEM768");
        assertThat(r.error()).isNull();
        assertThat(calls).containsExactly("mail.acme.example mx.acme.example:25 pqc");
    }

    @Test
    void classicalHostReportsWhatItNegotiates() {
        var r = checker(true, (ehlo, h, p, pqc) -> {
            if (pqc) throw new SSLHandshakeException("Received fatal alert: handshake_failure");
            return CLASSICAL;
        }).check("acme", "mail.acme.example", "mx.acme.example", 587);
        assertThat(r.postQuantum()).isFalse();
        assertThat(r.namedGroup()).isEqualTo("x25519");
        assertThat(r.error()).contains("TLSv1.3 with x25519").contains("deferred");
        assertThat(calls).containsExactly("mail.acme.example mx.acme.example:587 pqc", "mail.acme.example mx.acme.example:587 classical");
    }

    @Test
    void tlsFailureIsExplainedWithoutTheServersText() {
        var r = checker(true, (ehlo, h, p, pqc) -> {
            throw new IOException("STARTTLS required but not offered by mx.acme.example:25");
        }).check("acme", "mail.acme.example", "mx.acme.example", 25);
        assertThat(r.postQuantum()).isFalse();
        assertThat(r.namedGroup()).isNull();
        assertThat(r.error()).isEqualTo("The server does not offer STARTTLS");

        assertThat(RelayPqcChecker.explain(new IOException("Expected 220 for upstream greeting but got: 554 no service here")))
                .isEqualTo("The server answered 554 when we connected");
        assertThat(RelayPqcChecker.explain(new IOException("Expected 250 for EHLO but got: 421 4.7.0 go away")))
                .isEqualTo("The server answered 421 to EHLO");
        assertThat(RelayPqcChecker.explain(new IOException("Expected 220 for upstream greeting but got: HTTP/1.1 400")))
                .isEqualTo("The server did not answer like an SMTP server");
        assertThat(RelayPqcChecker.explain(new SSLHandshakeException("PKIX path building failed")))
                .contains("certificate");
        assertThat(RelayPqcChecker.explain(new ConnectException("Connection refused"))).contains("Could not connect");
        assertThat(RelayPqcChecker.explain(new UnknownHostException("x"))).contains("does not resolve");
    }

    @Test
    void refusesInternalHostsAndBadInput() {
        RelayPqcChecker t = checker(false, (ehlo, h, p, pqc) -> HYBRID);
        assertThat(t.check("acme", "mail.acme.example", "127.0.0.1", 25).error()).contains("private or internal");
        assertThat(t.check("acme", "mail.acme.example", "169.254.169.254", 25).error()).contains("private or internal");
        assertThat(t.check("acme", "mail.acme.example", "localhost", 25).error()).contains("private or internal");
        assertThat(t.check("acme", "mail.acme.example", "smtp://mx.example.com", 25).error()).contains("host name or IP");
        assertThat(t.check("acme", "mail.acme.example", "mx.example.com", 70000).error()).contains("port");
        assertThat(t.check("acme", "mail.acme.example", "no-such-host.invalid", 25).error()).contains("does not resolve");
        assertThat(calls).isEmpty();
    }

    @Test
    void greetsWithTheFallbackNameWhenTheTenantHasNone() {
        checker(true, (ehlo, h, p, pqc) -> HYBRID).check("acme", " ", "mx.acme.example", 25);
        assertThat(calls).containsExactly("fallback.example mx.acme.example:25 pqc");
    }

    @Test
    void eachTenantMayCheckOncePerInterval() {
        Instant now = Instant.parse("2026-12-07T12:00:00Z");
        RelayPqcChecker t = new RelayPqcChecker((ehlo, h, p, pqc) -> HYBRID, "fallback.example", true, Duration.ofSeconds(5),
                Clock.fixed(now, ZoneOffset.UTC));
        t.check("acme", "mail.acme.example", "mx.acme.example", 25);
        assertThatThrownBy(() -> t.check("acme", "mail.acme.example", "mx.acme.example", 25))
                .isInstanceOf(RelayPqcChecker.TooSoonException.class);
        t.check("globex", null, "mx.globex.example", 25);
    }
}
