package com.smtpproxy.management.policy;

import com.smtpproxy.management.audit.AuditAction;
import com.smtpproxy.management.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Optional;

/**
 * Writes to a tenant's current policy and its history. Each write runs in one transaction that
 * holds the policy row's lock ({@link CustomerPolicyRepository#findForUpdate}) from the
 * {@code If-Match} check to the commit, so two writers can't both win against the same ETag,
 * and the current row, its history row and the audit entry (Phase 9e) are written together.
 *
 * <p>The caller validates bodies; this class only stores them.
 */
@Service
public class PolicyService {

    /** The {@code If-Match} header named a version that is no longer (or not yet) current. */
    public static class PreconditionFailedException extends RuntimeException {
        private final String currentEtag;   // null: no policy stored

        PreconditionFailedException(String currentEtag) {
            super("If-Match does not match the current policy");
            this.currentEtag = currentEtag;
        }

        public String currentEtag() { return currentEtag; }
    }

    public record Written(long version, String etag) {}

    private final CustomerPolicyRepository repo;
    private final CustomerPolicyVersionRepository versionRepo;
    private final AuditService audit;

    public PolicyService(CustomerPolicyRepository repo, CustomerPolicyVersionRepository versionRepo,
                         AuditService audit) {
        this.repo = repo;
        this.versionRepo = versionRepo;
        this.audit = audit;
    }

    /**
     * Stores {@code body} as the next version and appends it to the history.
     *
     * @param ifMatch      the request's {@code If-Match} header, or null for an unconditional write
     * @param createOnly   the request sent {@code If-None-Match: *}: write only if no policy is stored
     * @param restoredFrom the version being rolled back to, or null for an ordinary PUT
     * @throws PreconditionFailedException when {@code ifMatch} is set and doesn't match, or
     *                                     {@code createOnly} is set and a policy exists
     */
    @Transactional
    public Written write(String customerId, String body, String contentType, String ifMatch,
                         boolean createOnly, String actor, Long restoredFrom) {
        Optional<CustomerPolicyEntity> current = repo.findForUpdate(customerId);
        checkIfMatch(ifMatch, current);
        if (createOnly && current.isPresent()) {
            throw new PreconditionFailedException(current.get().getEtag());
        }

        String etag = sha256Hex(body);
        Long previousVersion = current.map(CustomerPolicyEntity::getVersion).orElse(null);
        long nextVersion = previousVersion != null ? previousVersion + 1 : 1L;
        Instant now = Instant.now();

        CustomerPolicyEntity entity = current.orElseGet(CustomerPolicyEntity::new);
        entity.setCustomerId(customerId);
        entity.setVersion(nextVersion);
        entity.setEtag(etag);
        entity.setContentType(contentType);
        entity.setBody(body);
        entity.setUpdatedAt(now);
        repo.save(entity);

        versionRepo.save(new CustomerPolicyVersionEntity(
                customerId, nextVersion, etag, contentType, body, now, actor, restoredFrom));
        audit.recordAs(actor, customerId,
                restoredFrom != null ? AuditAction.POLICY_RESTORE : AuditAction.POLICY_UPDATE,
                "v" + nextVersion,
                AuditService.details("version", nextVersion, "restoredFrom", restoredFrom,
                        "previousVersion", previousVersion,
                        "contentType", contentType));
        return new Written(nextVersion, etag);
    }

    /**
     * Deletes the current policy (history is kept).
     *
     * @return false when there was no policy to delete
     * @throws PreconditionFailedException when {@code ifMatch} is set and doesn't match
     */
    @Transactional
    public boolean delete(String customerId, String ifMatch, String actor) {
        Optional<CustomerPolicyEntity> current = repo.findForUpdate(customerId);
        checkIfMatch(ifMatch, current);
        if (current.isEmpty()) return false;
        repo.delete(current.get());
        audit.recordAs(actor, customerId, AuditAction.POLICY_DELETE, "v" + current.get().getVersion(),
                AuditService.details("version", current.get().getVersion()));
        return true;
    }

    private static void checkIfMatch(String ifMatch, Optional<CustomerPolicyEntity> current) {
        if (ifMatch == null) return;
        String currentEtag = current.map(CustomerPolicyEntity::getEtag).orElse(null);
        if (!ifMatchSatisfied(ifMatch, currentEtag)) {
            throw new PreconditionFailedException(currentEtag);
        }
    }

    /** RFC 9110 §13.1.2: {@code If-None-Match: *} on a write means "only if nothing is there yet". */
    static boolean isCreateOnly(String ifNoneMatch) {
        return ifNoneMatch != null && ifNoneMatch.trim().equals("*");
    }

    /**
     * RFC 9110 §13.1.1: {@code *} matches any current representation; otherwise one of the
     * listed entity tags must equal the current one under strong comparison, so a weak
     * {@code W/"…"} tag never matches.
     *
     * @param currentEtag unquoted, or null when no policy is stored
     */
    static boolean ifMatchSatisfied(String ifMatch, String currentEtag) {
        if (currentEtag == null) return false;
        String quoted = "\"" + currentEtag + "\"";
        for (String tag : ifMatch.split(",")) {
            String t = tag.trim();
            if (t.equals("*") || t.equals(quoted)) return true;
        }
        return false;
    }

    static String sha256Hex(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
