package com.smtpproxy.management.customer;

import org.springdoc.core.annotations.ParameterObject;
import com.smtpproxy.management.deployment.DeploymentStatus;
import com.smtpproxy.management.deployment.TenantDeploymentEntity;
import com.smtpproxy.management.deployment.TenantDeploymentRepository;
import com.smtpproxy.management.policy.PolicyStatusService;
import com.smtpproxy.management.policy.PolicyStatusService.PolicyStatusView;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import jakarta.persistence.criteria.Predicate;
import jakarta.persistence.criteria.Subquery;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.data.web.PagedModel;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Operator-only tenant list for the portal (Phase 9e): each customer with its proxy deployment's
 * provisioning status and its applied vs. current policy version, one page at a time.
 */
@RestController
public class TenantOverviewController {

    /** The Job's last message is left out here; {@code GET /admin/v1/tenants/{id}/deployment} has it. */
    public record DeploymentSummary(DeploymentStatus status, String hostname, int smtpPort, int submissionPort,
                                    int attempt, String requestedBy, Instant updatedAt, boolean hasMessage) {
        static DeploymentSummary from(TenantDeploymentEntity d) {
            return new DeploymentSummary(d.getStatus(), d.getHostname(), d.getSmtpPort(), d.getSubmissionPort(),
                    d.getAttempt(), d.getRequestedBy(), d.getUpdatedAt(),
                    d.getMessage() != null && !d.getMessage().isBlank());
        }
    }

    /**
     * @param deployment null when the proxy isn't managed through the API (none yet, or installed
     *                   by the deploy scripts)
     * @param policy     null when the tenant's storage can't be read
     */
    public record TenantOverview(String customerId, String displayName, String contactEmail, Instant createdAt,
                                 DeploymentSummary deployment, PolicyStatusView policy) {}

    /** {@code deployment} filter value for customers without a deployment row. */
    static final String NONE = "NONE";

    private final CustomerRepository customers;
    private final TenantDeploymentRepository deployments;
    private final PolicyStatusService policyStatus;

    public TenantOverviewController(CustomerRepository customers, TenantDeploymentRepository deployments,
                                    PolicyStatusService policyStatus) {
        this.customers = customers;
        this.deployments = deployments;
        this.policyStatus = policyStatus;
    }

    @Operation(summary = "Tenants with provisioning and policy status (operators)",
            description = "Paged and sorted like /api/v1/customers. Filters: q (id or display name), "
                    + "deployment (repeatable: PENDING, READY, FAILED, REMOVING, REMOVE_FAILED or NONE).")
    @GetMapping("/admin/v1/tenants")
    public PagedModel<TenantOverview> list(
            @RequestParam(required = false) String q,
            @Parameter(description = "Deployment status, or NONE") @RequestParam(required = false) List<String> deployment,
            @ParameterObject Pageable pageable) {
        Specification<CustomerEntity> spec = Specification.where(search(q)).and(deploymentIn(deployment));
        Page<CustomerEntity> page = customers.findAll(spec, CustomerController.SORT.apply(pageable));
        List<String> ids = page.map(CustomerEntity::getCustomerId).getContent();
        Map<String, TenantDeploymentEntity> deps = deployments.findAllById(ids).stream()
                .collect(Collectors.toMap(TenantDeploymentEntity::getCustomerId, Function.identity()));
        Map<String, PolicyStatusView> policies = policyStatus.statuses(ids);
        return new PagedModel<>(page.map(c -> {
            TenantDeploymentEntity d = deps.get(c.getCustomerId());
            return new TenantOverview(c.getCustomerId(), c.getDisplayName(), c.getContactEmail(), c.getCreatedAt(),
                    d != null ? DeploymentSummary.from(d) : null, policies.get(c.getCustomerId()));
        }));
    }

    private static Specification<CustomerEntity> search(String q) {
        if (q == null || q.isBlank()) return null;
        String like = "%" + q.trim().toLowerCase(Locale.ROOT)
                .replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%";
        return (root, query, cb) -> cb.or(
                cb.like(cb.lower(root.get("customerId")), like, '\\'),
                cb.like(cb.lower(root.get("displayName")), like, '\\'));
    }

    private static Specification<CustomerEntity> deploymentIn(List<String> values) {
        if (values == null || values.isEmpty()) return null;
        Set<DeploymentStatus> statuses = EnumSet.noneOf(DeploymentStatus.class);
        boolean none = false;
        for (String v : values) {
            for (String part : v.split(",")) {
                String s = part.trim().toUpperCase(Locale.ROOT);
                if (s.isEmpty()) continue;
                if (s.equals(NONE)) {
                    none = true;
                    continue;
                }
                try {
                    statuses.add(DeploymentStatus.valueOf(s));
                } catch (IllegalArgumentException e) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                            "Unknown deployment status '" + part.trim() + "'; use " + List.of(DeploymentStatus.values())
                                    + " or " + NONE);
                }
            }
        }
        if (statuses.isEmpty() && !none) return null;
        boolean wantNone = none;
        return (root, query, cb) -> {
            List<Predicate> any = new ArrayList<>();
            Subquery<String> sub = query.subquery(String.class);
            var d = sub.from(TenantDeploymentEntity.class);
            sub.select(d.get("customerId")).where(cb.equal(d.get("customerId"), root.get("customerId")));
            if (!statuses.isEmpty()) {
                Subquery<String> withStatus = query.subquery(String.class);
                var ds = withStatus.from(TenantDeploymentEntity.class);
                withStatus.select(ds.get("customerId")).where(
                        cb.equal(ds.get("customerId"), root.get("customerId")), ds.get("status").in(statuses));
                any.add(cb.exists(withStatus));
            }
            if (wantNone) any.add(cb.not(cb.exists(sub)));
            return cb.or(any.toArray(Predicate[]::new));
        };
    }
}
