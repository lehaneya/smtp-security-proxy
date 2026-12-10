package com.smtpproxy.proxy;

import com.smtpproxy.common.relay.ClientCertificate;
import io.netty.handler.ssl.util.SelfSignedCertificate;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** {@link ClientCertificate}: PEM loading and the checks that stop a broken setting at startup. */
class ClientCertificateTest {

    private static SelfSignedCertificate a;
    private static SelfSignedCertificate b;
    @TempDir Path tmp;

    @BeforeAll
    static void certs() throws Exception {
        a = new SelfSignedCertificate("smtpproxy.acme.test");
        b = new SelfSignedCertificate("other.test");
    }

    @AfterAll
    static void cleanup() {
        a.delete();
        b.delete();
    }

    @Test
    void loadsAMatchingPemPair() throws Exception {
        ClientCertificate c = ClientCertificate.load(a.certificate().toPath(), a.privateKey().toPath());
        assertThat(c.subject()).contains("CN=smtpproxy.acme.test");
        assertThat(c.leaf()).isEqualTo(a.cert());
        assertThat(c.expired(Instant.now())).isFalse();
        assertThat(c.keyManager().chooseClientAlias(new String[]{"RSA"}, null, null)).isNotNull();
        assertThat(c.keyManager().chooseClientAlias(new String[]{"EC"}, null, null)).isNull();
    }

    @Test
    void refusesAKeyFromAnotherCertificate() {
        assertThatThrownBy(() -> ClientCertificate.load(a.certificate().toPath(), b.privateKey().toPath()))
                .isInstanceOf(GeneralSecurityException.class).hasMessageContaining("does not belong");
    }

    @Test
    void explainsHowToConvertAPkcs1Key() throws Exception {
        Path key = tmp.resolve("key.pem");
        Files.writeString(key, "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n");
        assertThatThrownBy(() -> ClientCertificate.load(a.certificate().toPath(), key))
                .isInstanceOf(GeneralSecurityException.class)
                .hasMessageContaining("PKCS#1").hasMessageContaining("openssl pkcs8 -topk8");
    }

    @Test
    void settingsMustComeInPairsAndLoad() {
        assertThat(ClientCertificate.fromSettings("C", "", "K", " ")).isNull();
        assertThatThrownBy(() -> ClientCertificate.fromSettings("C", "/x.pem", "K", ""))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("set together");
        assertThatThrownBy(() -> ClientCertificate.fromSettings("C", "/nonexistent.pem", "K", "/nonexistent.key"))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("C=/nonexistent.pem");
    }
}
