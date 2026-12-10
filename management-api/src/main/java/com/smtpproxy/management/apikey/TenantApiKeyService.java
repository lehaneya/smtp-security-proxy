package com.smtpproxy.management.apikey;

import com.smtpproxy.common.tenant.TenantIds;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Issues, authenticates and revokes tenant API keys. A key is {@value #KEY_PREFIX} followed by
 * 32 random bytes in base64url (256 bits), so it cannot be guessed and its SHA-256 can be used
 * directly as the lookup key.
 */
@Service
public class TenantApiKeyService {

    static final String KEY_PREFIX = "smpk_";
    private static final int DISPLAY_PREFIX_LENGTH = KEY_PREFIX.length() + 6;

    /** The plaintext key is only ever in this record, returned once from {@link #issue}. */
    public record IssuedKey(TenantApiKeyEntity entity, String plaintextKey) {}

    private final TenantApiKeyRepository repo;
    private final SecureRandom random = new SecureRandom();

    public TenantApiKeyService(TenantApiKeyRepository repo) {
        this.repo = repo;
    }

    public IssuedKey issue(String customerId, String description) {
        TenantIds.validate(customerId);
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        String key = KEY_PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        TenantApiKeyEntity entity = new TenantApiKeyEntity(
                UUID.randomUUID(), customerId, sha256Hex(key),
                key.substring(0, DISPLAY_PREFIX_LENGTH), description, Instant.now());
        repo.save(entity);
        return new IssuedKey(entity, key);
    }

    /** @return the customer the key belongs to, if it is a live (unrevoked) tenant key */
    public Optional<String> authenticate(String presentedKey) {
        if (presentedKey == null || !presentedKey.startsWith(KEY_PREFIX)) {
            return Optional.empty();
        }
        return repo.findByKeyHashAndRevokedAtIsNull(sha256Hex(presentedKey))
                .map(TenantApiKeyEntity::getCustomerId);
    }

    public List<TenantApiKeyEntity> list(String customerId) {
        return repo.findByCustomerIdOrderByCreatedAtDesc(customerId);
    }

    /** @return false when no key with that id belongs to the customer */
    public boolean revoke(String customerId, UUID keyId) {
        return repo.findById(keyId)
                .filter(k -> k.getCustomerId().equals(customerId))
                .map(k -> {
                    if (k.getRevokedAt() == null) {
                        k.setRevokedAt(Instant.now());
                        repo.save(k);
                    }
                    return true;
                })
                .orElse(false);
    }

    /** Removes every key of a tenant; used when the tenant is deprovisioned. */
    public void deleteAll(String customerId) {
        repo.deleteAllByCustomerId(customerId);
    }

    static String sha256Hex(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return java.util.HexFormat.of().formatHex(md.digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
