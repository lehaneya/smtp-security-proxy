package com.smtpproxy.management.customer;

import org.springdoc.core.annotations.ParameterObject;
import com.smtpproxy.common.tenant.TenantIds;
import com.smtpproxy.management.audit.AuditAction;
import com.smtpproxy.management.audit.AuditService;
import com.smtpproxy.management.deployment.DeploymentController;
import com.smtpproxy.management.deployment.DeploymentService;
import com.smtpproxy.management.multitenancy.TenantProvisioningService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import com.smtpproxy.management.web.SortAllowList;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.web.PagedModel;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.Map;

/**
 * Tenant (customer) registration CRUD.
 *
 * <p>PUT is idempotent — creates or updates. Callers should PUT before creating policies
 * so that foreign-key–style lookups work correctly in the portal.
 */
@RestController
@RequestMapping("/api/v1/customers")
public class CustomerController {

    private static final Logger log = LoggerFactory.getLogger(CustomerController.class);

    public record CustomerRequest(String displayName, String contactEmail) {}

    public record CustomerView(String customerId, String displayName, String contactEmail,
                               Instant createdAt, Instant updatedAt) {
        static CustomerView from(CustomerEntity e) {
            return new CustomerView(e.getCustomerId(), e.getDisplayName(), e.getContactEmail(),
                    e.getCreatedAt(), e.getUpdatedAt());
        }
    }

    private final CustomerRepository repo;
    private final TenantProvisioningService provisioningService;
    private final DeploymentService deployments;
    private final AuditService audit;
    private final TransactionTemplate tx;

    public CustomerController(CustomerRepository repo, TenantProvisioningService provisioningService,
                              DeploymentService deployments, AuditService audit,
                              PlatformTransactionManager txManager) {
        this.repo = repo;
        this.provisioningService = provisioningService;
        this.deployments = deployments;
        this.audit = audit;
        this.tx = new TransactionTemplate(txManager);
    }

    static final SortAllowList SORT = new SortAllowList(
            Map.of("customerId", "customerId", "displayName", "displayName",
                    "createdAt", "createdAt", "updatedAt", "updatedAt"),
            Sort.by("customerId"),
            "customerId");

    /**
     * Paged ({@code ?page&size&sort}, default {@code customerId asc}). {@code q} filters on a
     * case-insensitive substring of the id or display name.
     */
    @GetMapping
    public PagedModel<CustomerView> list(@RequestParam(required = false) String q, @ParameterObject Pageable pageable) {
        Pageable p = SORT.apply(pageable);
        Page<CustomerEntity> page = q == null || q.isBlank()
                ? repo.findAll(p)
                : repo.findByCustomerIdContainingIgnoreCaseOrDisplayNameContainingIgnoreCase(q.trim(), q.trim(), p);
        return new PagedModel<>(page.map(CustomerView::from));
    }

    @GetMapping("/{customerId}")
    public ResponseEntity<CustomerView> get(@PathVariable String customerId) {
        return repo.findById(customerId)
                .map(e -> ResponseEntity.ok(CustomerView.from(e)))
                .orElseGet(() -> ResponseEntity.notFound().build());
    }

    @PutMapping("/{customerId}")
    public ResponseEntity<CustomerView> upsert(@PathVariable String customerId,
                                               @RequestBody CustomerRequest req) {
        if (!TenantIds.CUSTOMER_ID_PATTERN.matcher(customerId).matches()) {
            return ResponseEntity.badRequest().build();
        }
        if (req.displayName() == null || req.displayName().isBlank()
                || req.contactEmail() == null || req.contactEmail().isBlank()) {
            return ResponseEntity.badRequest().build();
        }
        Instant now = Instant.now();
        boolean created = !repo.existsById(customerId);
        if (created) {
            // Provision before saving the row: if provisioning fails, no row is saved and the
            // client's retry takes the "created" path again (provisioning is idempotent).
            // Saving first would leave a customer whose schemas never get created.
            try {
                provisioningService.provision(customerId);
            } catch (RuntimeException e) {
                log.error("provisioning failed for customer={}: {}", customerId, e.getMessage(), e);
                return ResponseEntity.status(502).build();
            }
        }
        CustomerEntity entity = tx.execute(s -> {
            CustomerEntity e = repo.findById(customerId).orElseGet(() ->
                    new CustomerEntity(customerId, req.displayName(), req.contactEmail(), now));
            var changed = new java.util.ArrayList<String>();
            if (!req.displayName().equals(e.getDisplayName())) changed.add("displayName");
            if (!req.contactEmail().equals(e.getContactEmail())) changed.add("contactEmail");
            e.setDisplayName(req.displayName());
            e.setContactEmail(req.contactEmail());
            e.setUpdatedAt(now);
            CustomerEntity saved = repo.save(e);
            if (created) {
                audit.record(customerId, AuditAction.CUSTOMER_CREATE, null,
                        AuditService.details("displayName", req.displayName()));
            } else if (!changed.isEmpty()) {
                audit.record(customerId, AuditAction.CUSTOMER_UPDATE, null,
                        AuditService.details("changed", changed));
            }
            return saved;
        });
        return created
                ? ResponseEntity.status(201).body(CustomerView.from(entity))
                : ResponseEntity.ok(CustomerView.from(entity));
    }

    /**
     * With a deployment (Phase 9b), starts the teardown Job and answers 202; the reconciler drops
     * storage and this row once the proxy is gone. Without one, removes storage now (204).
     */
    @DeleteMapping("/{customerId}")
    public ResponseEntity<?> delete(@PathVariable String customerId) {
        if (!repo.existsById(customerId)) {
            return ResponseEntity.notFound().build();
        }
        var deployment = deployments.find(customerId);
        if (deployment.isPresent()) {
            try {
                var d = deployments.remove(customerId, true, AuditService.currentActor());
                return ResponseEntity.accepted().body(DeploymentController.DeploymentView.from(d));
            } catch (DeploymentService.Conflict e) {
                return ResponseEntity.status(409).contentType(MediaType.TEXT_PLAIN).body(e.getMessage());
            } catch (DeploymentService.LaunchFailed e) {
                return ResponseEntity.status(502).body(DeploymentController.DeploymentView.from(e.deployment()));
            }
        }
        // Deprovision before deleting the row: if it fails the row stays, so the customer is
        // still listed and the DELETE can be retried (deprovisioning is idempotent).
        try {
            provisioningService.deprovision(customerId);
        } catch (RuntimeException e) {
            log.error("deprovisioning failed for customer={}: {}", customerId, e.getMessage(), e);
            return ResponseEntity.status(502).build();
        }
        tx.executeWithoutResult(s -> {
            repo.deleteById(customerId);
            audit.record(customerId, AuditAction.CUSTOMER_DELETE, null, null);
        });
        return ResponseEntity.noContent().build();
    }
}
