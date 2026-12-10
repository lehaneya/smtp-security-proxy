package com.smtpproxy.proxy;

import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCrypt;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class SmtpAuthenticatorTest {

    private static final String HASH = BCrypt.hashpw("correct horse battery", BCrypt.gensalt(4));

    @Test
    void envOnly() {
        SmtpAuthenticator a = SmtpAuthenticator.fromEnv(Map.of("dev", "devpass"));
        assertThat(a.required()).isTrue();
        assertThat(a.verify("dev", "devpass")).isEqualTo(SmtpAuthenticator.Result.OK);
        assertThat(a.verify("dev", "wrong")).isEqualTo(SmtpAuthenticator.Result.INVALID);
        assertThat(a.verify("nobody", "devpass")).isEqualTo(SmtpAuthenticator.Result.INVALID);
        assertThat(SmtpAuthenticator.fromEnv(Map.of()).required()).isFalse();
    }

    @Test
    void apiUsersAreRequiredAndUnavailableUntilLoaded() {
        SmtpAuthenticator a = new SmtpAuthenticator(Map.of(), true);
        assertThat(a.required()).isTrue();
        assertThat(a.verify("alice", "correct horse battery")).isEqualTo(SmtpAuthenticator.Result.UNAVAILABLE);

        a.updateApiUsers(Map.of("alice", HASH));
        assertThat(a.verify("alice", "correct horse battery")).isEqualTo(SmtpAuthenticator.Result.OK);
        assertThat(a.verify("alice", "wrong")).isEqualTo(SmtpAuthenticator.Result.INVALID);
        assertThat(a.verify("bob", "correct horse battery")).isEqualTo(SmtpAuthenticator.Result.INVALID);
    }

    @Test
    void emptyApiUserListStillRequiresAuthAndAdmitsNobody() {
        SmtpAuthenticator a = new SmtpAuthenticator(Map.of(), true);
        a.updateApiUsers(Map.of());
        assertThat(a.required()).isTrue();
        assertThat(a.verify("alice", "anything-at-all")).isEqualTo(SmtpAuthenticator.Result.INVALID);
    }

    @Test
    void envAndApiUsersBothWork() {
        SmtpAuthenticator a = new SmtpAuthenticator(Map.of("dev", "devpass"), true);
        assertThat(a.verify("dev", "devpass")).isEqualTo(SmtpAuthenticator.Result.OK);   // before API load
        a.updateApiUsers(Map.of("alice", HASH));
        assertThat(a.verify("alice", "correct horse battery")).isEqualTo(SmtpAuthenticator.Result.OK);
    }

    @Test
    void overlongPasswordAndMalformedHashAreInvalid() {
        SmtpAuthenticator a = new SmtpAuthenticator(Map.of(), true);
        a.updateApiUsers(Map.of("alice", HASH, "broken", "not-a-bcrypt-hash"));
        // bcrypt would ignore everything past byte 72; such a password must not match
        assertThat(a.verify("alice", "correct horse battery" + "x".repeat(80)))
                .isEqualTo(SmtpAuthenticator.Result.INVALID);
        assertThat(a.verify("broken", "whatever")).isEqualTo(SmtpAuthenticator.Result.INVALID);
    }
}
