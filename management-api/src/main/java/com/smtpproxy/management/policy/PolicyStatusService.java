package com.smtpproxy.management.policy;

import com.smtpproxy.common.tenant.TenantContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * The current policy version next to what the tenant's proxy runs (Phase 9e), for the portal's
 * overview and the operator's tenant list.
 */
@Service
public class PolicyStatusService {

    private static final Logger log = LoggerFactory.getLogger(PolicyStatusService.class);

    /**
     * <ul>
     *   <li>{@code NO_POLICY}: nothing is stored (the proxy keeps whatever it last loaded).</li>
     *   <li>{@code NEVER_POLLED}: no proxy has fetched this tenant's policy with its key yet.</li>
     *   <li>{@code OFFLINE}: the last poll is older than {@code management.policy-sync.offline-after}.</li>
     *   <li>{@code PENDING}: the proxy runs another version, or hasn't confirmed the one it was
     *       handed yet (it confirms on its next poll).</li>
     *   <li>{@code UP_TO_DATE}: the proxy runs the current policy.</li>
     * </ul>
     */
    public enum State { NO_POLICY, NEVER_POLLED, OFFLINE, PENDING, UP_TO_DATE }

    /**
     * @param appliedVersion   the version the proxy runs; null when unknown (none yet, or a body
     *                         that is no longer in the history)
     * @param deliveredVersion the version last handed to the proxy
     */
    public record PolicyStatusView(String customerId, State state,
                                   Long currentVersion, String currentEtag,
                                   Long appliedVersion, String appliedEtag,
                                   Long deliveredVersion, Instant deliveredAt,
                                   Instant lastPolledAt) {}

    private final CustomerPolicyRepository policies;
    private final ProxyPolicySyncRepository syncs;
    private final Duration offlineAfter;

    public PolicyStatusService(CustomerPolicyRepository policies, ProxyPolicySyncRepository syncs,
                               @Value("${management.policy-sync.offline-after:PT10M}") Duration offlineAfter) {
        this.policies = policies;
        this.syncs = syncs;
        this.offlineAfter = offlineAfter;
    }

    /** For one tenant; must run in that tenant's context. */
    public PolicyStatusView status(String customerId) {
        return combine(customerId, policies.findById(customerId).orElse(null),
                syncs.findById(customerId).orElse(null));
    }

    /**
     * For a page of tenants: one query for the sync rows, and one per tenant for its current
     * policy, which lives in the tenant's schema. A tenant whose schema can't be read gets null.
     */
    public Map<String, PolicyStatusView> statuses(Collection<String> customerIds) {
        Map<String, ProxyPolicySyncEntity> sync = syncs.findAllById(customerIds).stream()
                .collect(Collectors.toMap(ProxyPolicySyncEntity::getCustomerId, Function.identity()));
        Map<String, PolicyStatusView> out = new LinkedHashMap<>();
        for (String id : customerIds) {
            Optional<String> previous = TenantContext.get();
            try {
                TenantContext.set(id);
                out.put(id, combine(id, policies.findById(id).orElse(null), sync.get(id)));
            } catch (RuntimeException e) {
                log.warn("[{}] policy status unavailable: {}", id, e.getMessage());
                out.put(id, null);
            } finally {
                previous.ifPresentOrElse(TenantContext::set, TenantContext::clear);
            }
        }
        return out;
    }

    private PolicyStatusView combine(String customerId, CustomerPolicyEntity current, ProxyPolicySyncEntity sync) {
        State state;
        if (current == null) state = State.NO_POLICY;
        else if (sync == null) state = State.NEVER_POLLED;
        else if (sync.getLastPollAt().plus(offlineAfter).isBefore(Instant.now())) state = State.OFFLINE;
        else if (current.getEtag().equals(sync.getAppliedEtag())) state = State.UP_TO_DATE;
        else state = State.PENDING;
        return new PolicyStatusView(customerId, state,
                current != null ? current.getVersion() : null, current != null ? current.getEtag() : null,
                sync != null ? sync.getAppliedVersion() : null, sync != null ? sync.getAppliedEtag() : null,
                sync != null ? sync.getDeliveredVersion() : null, sync != null ? sync.getDeliveredAt() : null,
                sync != null ? sync.getLastPollAt() : null);
    }
}
