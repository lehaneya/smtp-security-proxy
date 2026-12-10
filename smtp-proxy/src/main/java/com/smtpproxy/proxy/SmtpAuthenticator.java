package com.smtpproxy.proxy;

import org.springframework.security.crypto.bcrypt.BCrypt;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Checks SMTP AUTH credentials on the submission port against two sources:
 * <ul>
 *   <li><b>Env</b> ({@code SMTP_AUTH_CREDENTIALS}, plaintext {@code user:pass}). For local dev
 *       and tests.</li>
 *   <li><b>Management API</b>: the tenant's SMTP users as bcrypt hashes, polled by
 *       {@link SmtpUserRefreshService} and swapped in with {@link #updateApiUsers}.</li>
 * </ul>
 *
 * <p>AUTH is required on submission when either source is configured. Once the API source is
 * configured, an empty user list means nobody can submit: removing the last user never turns
 * the submission port into an open relay.
 *
 * <p>Thread-safe. {@link #verify} runs bcrypt, which is deliberately slow; call it off the
 * Netty event loop.
 */
public class SmtpAuthenticator {

    public enum Result {
        /** Credentials match. */
        OK,
        /** Unknown user or wrong password. */
        INVALID,
        /** API users are configured but none have loaded yet: the client should retry later. */
        UNAVAILABLE,
        /** Too many password checks are running: the client should retry later. Set by the caller. */
        BUSY
    }

    /** Compared against when the user is unknown, so a miss costs as much as a hit. */
    private static final String DUMMY_HASH = BCrypt.hashpw("not-a-real-password", BCrypt.gensalt(10));

    private final Map<String, String> envCredentials;
    private final boolean apiUsersEnabled;
    /** username → bcrypt hash; {@code null} until the first successful fetch. */
    private final AtomicReference<Map<String, String>> apiUsers = new AtomicReference<>();
    private final AuthThrottle throttle;

    /**
     * @param envCredentials  plaintext credentials from {@code SMTP_AUTH_CREDENTIALS}; may be empty
     * @param apiUsersEnabled whether SMTP users are fetched from the management API
     */
    public SmtpAuthenticator(Map<String, String> envCredentials, boolean apiUsersEnabled) {
        this(envCredentials, apiUsersEnabled, new AuthThrottle(AuthThrottle.Settings.defaults()));
    }

    /**
     * @param throttle failure limits and bcrypt concurrency applied by the SMTP session
     */
    public SmtpAuthenticator(Map<String, String> envCredentials, boolean apiUsersEnabled,
                             AuthThrottle throttle) {
        this.envCredentials = Map.copyOf(envCredentials);
        this.apiUsersEnabled = apiUsersEnabled;
        this.throttle = throttle;
    }

    /** Brakes on password guessing, shared by every connection that uses this authenticator. */
    public AuthThrottle throttle() {
        return throttle;
    }

    /** Env credentials only (no API source). */
    public static SmtpAuthenticator fromEnv(Map<String, String> envCredentials) {
        return new SmtpAuthenticator(envCredentials, false);
    }

    /** Whether submission requires AUTH. */
    public boolean required() {
        return apiUsersEnabled || !envCredentials.isEmpty();
    }

    /** Replaces the API users (username → bcrypt hash). */
    public void updateApiUsers(Map<String, String> usernameToHash) {
        apiUsers.set(Map.copyOf(usernameToHash));
    }

    /** Whether API users have loaded at least once. */
    public boolean apiUsersLoaded() {
        return apiUsers.get() != null;
    }

    public Result verify(String username, String password) {
        if (username == null || password == null) return Result.INVALID;

        String envPassword = envCredentials.get(username);
        if (envPassword != null && constantTimeEquals(envPassword, password)) {
            return Result.OK;
        }
        if (!apiUsersEnabled) return Result.INVALID;

        Map<String, String> users = apiUsers.get();
        if (users == null) return Result.UNAVAILABLE;

        String hash = users.get(username);
        boolean match = checkBcrypt(password, hash != null ? hash : DUMMY_HASH);
        return match && hash != null ? Result.OK : Result.INVALID;
    }

    private static boolean checkBcrypt(String password, String hash) {
        // bcrypt only reads the first 72 bytes; the API refuses longer passwords, so a longer
        // one here can't be valid.
        if (password.getBytes(StandardCharsets.UTF_8).length > 72) {
            BCrypt.checkpw("x", DUMMY_HASH);   // keep the timing the same
            return false;
        }
        try {
            return BCrypt.checkpw(password, hash);
        } catch (IllegalArgumentException e) {
            return false;   // malformed stored hash
        }
    }

    private static boolean constantTimeEquals(String a, String b) {
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }
}
