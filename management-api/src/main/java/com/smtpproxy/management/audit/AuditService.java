package com.smtpproxy.management.audit;

import com.smtpproxy.management.security.SecurityConfig;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Writes the audit log (Phase 9e). Callers record inside the transaction of the change itself
 * where there is one, so a change and its entry commit or roll back together.
 *
 * <p>{@code details} must never hold secrets, passwords, keys or message content.
 */
@Service
public class AuditService {

    /** Header naming the person behind an operator-key call; see {@link SecurityConfig#actorOf}. */
    public static final String ACTOR_HEADER = "X-Actor";

    /** Actor of changes made by the API itself, such as a provisioning Job's outcome. */
    public static final String SYSTEM = "system";

    private final AuditEventRepository repo;

    public AuditService(AuditEventRepository repo) {
        this.repo = repo;
    }

    /** Records an action by the current caller (see {@link #currentActor()}). */
    @Transactional
    public void record(String customerId, AuditAction action, String target, Map<String, Object> details) {
        recordAs(currentActor(), customerId, action, target, details);
    }

    @Transactional
    public void recordAs(String actor, String customerId, AuditAction action, String target,
                         Map<String, Object> details) {
        repo.save(new AuditEventEntity(Instant.now(), customerId, truncate(actor, 255), action,
                truncate(target, 255), details == null || details.isEmpty() ? null : details));
    }

    /**
     * The current request's caller as an audit actor ({@code operator}, {@code operator:<name>},
     * {@code user:<name>}), honoring {@code X-Actor} for the shared operator key; {@link #SYSTEM}
     * outside a request.
     */
    public static String currentActor() {
        var auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null) return SYSTEM;
        String header = RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes a
                ? a.getRequest().getHeader(ACTOR_HEADER) : null;
        return SecurityConfig.actorOf(auth, header);
    }

    /** A details map from key/value pairs; null values are left out. */
    public static Map<String, Object> details(Object... keyValues) {
        if (keyValues.length % 2 != 0) throw new IllegalArgumentException("key/value pairs expected");
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < keyValues.length; i += 2) {
            if (keyValues[i + 1] != null) m.put((String) keyValues[i], keyValues[i + 1]);
        }
        return m;
    }

    private static String truncate(String s, int max) {
        return s == null || s.length() <= max ? s : s.substring(0, max);
    }
}
