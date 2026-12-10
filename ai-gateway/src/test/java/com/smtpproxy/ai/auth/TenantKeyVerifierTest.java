package com.smtpproxy.ai.auth;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicReference;

import static com.github.tomakehurst.wiremock.client.WireMock.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Test plan AI-04: the gateway trusts a tenant key only when the management API does. */
class TenantKeyVerifierTest {

    WireMockServer wm;
    final AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-12-08T00:00:00Z"));
    TenantKeyVerifier verifier;

    @BeforeEach void start() {
        wm = new WireMockServer(WireMockConfiguration.options().dynamicPort());
        wm.start();
        Clock clock = new Clock() {
            public ZoneOffset getZone() { return ZoneOffset.UTC; }
            public Clock withZone(java.time.ZoneId z) { return this; }
            public Instant instant() { return now.get(); }
        };
        verifier = new TenantKeyVerifier(wm.baseUrl(), HttpClient.newHttpClient(), clock);
    }

    @AfterEach void stop() { wm.stop(); }

    @Test
    void validKeyIsCachedForAMinute() throws Exception {
        wm.stubFor(get("/api/v1/customers/acme/key-check").withHeader("X-API-Key", equalTo("smpk_good"))
                .willReturn(aResponse().withStatus(204)));
        assertThat(verifier.verify("acme", "smpk_good")).isTrue();
        assertThat(verifier.verify("acme", "smpk_good")).isTrue();
        wm.verify(1, getRequestedFor(urlEqualTo("/api/v1/customers/acme/key-check")));
        now.set(now.get().plusSeconds(61));
        assertThat(verifier.verify("acme", "smpk_good")).isTrue();
        wm.verify(2, getRequestedFor(urlEqualTo("/api/v1/customers/acme/key-check")));
    }

    @Test
    void anotherTenantsKeyIsRefused() throws Exception {
        wm.stubFor(get("/api/v1/customers/globex/key-check").willReturn(aResponse().withStatus(403)));
        assertThat(verifier.verify("globex", "smpk_acmes_key")).isFalse();
    }

    @Test
    void refusalIsCachedBriefly() throws Exception {
        wm.stubFor(get(anyUrl()).willReturn(aResponse().withStatus(401)));
        assertThat(verifier.verify("acme", "smpk_bad")).isFalse();
        assertThat(verifier.verify("acme", "smpk_bad")).isFalse();
        wm.verify(1, getRequestedFor(anyUrl()));
        now.set(now.get().plusSeconds(11));
        verifier.verify("acme", "smpk_bad");
        wm.verify(2, getRequestedFor(anyUrl()));
    }

    @Test
    void nonTenantKeysAreRefusedWithoutACall() throws Exception {
        assertThat(verifier.verify("acme", "admin-key")).isFalse();
        assertThat(verifier.verify("acme", null)).isFalse();
        assertThat(wm.getAllServeEvents()).isEmpty();
    }

    @Test
    void managementApiErrorIsUnavailableNotRefused() {
        wm.stubFor(get(anyUrl()).willReturn(aResponse().withStatus(500)));
        assertThatThrownBy(() -> verifier.verify("acme", "smpk_x")).isInstanceOf(TenantKeyVerifier.Unavailable.class);
        wm.stop();
        assertThatThrownBy(() -> verifier.verify("acme", "smpk_y")).isInstanceOf(TenantKeyVerifier.Unavailable.class);
    }
}
