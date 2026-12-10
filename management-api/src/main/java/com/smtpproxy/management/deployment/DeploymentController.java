package com.smtpproxy.management.deployment;

import com.smtpproxy.common.tenant.TenantIds;
import com.smtpproxy.management.audit.AuditService;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.Comparator;
import java.util.List;

/**
 * Operator-only (Phase 9b): a customer's smtp-proxy deployment, carried out by a
 * tenant-provisioner Job. PUT and DELETE answer 202 at once; poll GET until the status leaves
 * {@code PENDING} / {@code REMOVING}.
 */
@RestController
@RequestMapping("/admin/v1")
public class DeploymentController {

    public record DeploymentView(String customerId, DeploymentStatus status, String message,
                                 String hostname, String relayHost, int relayPort,
                                 int smtpPort, int submissionPort, int attempt, String jobName,
                                 boolean deleteCustomer, String requestedBy,
                                 Instant createdAt, Instant updatedAt) {
        public static DeploymentView from(TenantDeploymentEntity e) {
            return new DeploymentView(e.getCustomerId(), e.getStatus(), e.getMessage(), e.getHostname(),
                    e.getRelayHost(), e.getRelayPort(), e.getSmtpPort(), e.getSubmissionPort(),
                    e.getAttempt(), e.getJobName(), e.isDeleteCustomer(), e.getRequestedBy(),
                    e.getCreatedAt(), e.getUpdatedAt());
        }
    }

    private final DeploymentService service;

    public DeploymentController(DeploymentService service) {
        this.service = service;
    }

    @GetMapping("/deployments")
    public List<DeploymentView> list() {
        return service.list().stream()
                .sorted(Comparator.comparing(TenantDeploymentEntity::getCustomerId))
                .map(DeploymentView::from).toList();
    }

    @GetMapping("/tenants/{customerId}/deployment")
    public ResponseEntity<DeploymentView> get(@PathVariable String customerId) {
        return service.find(customerId)
                .map(e -> ResponseEntity.ok(DeploymentView.from(e)))
                .orElseGet(() -> ResponseEntity.notFound().build());
    }

    @PutMapping("/tenants/{customerId}/deployment")
    public ResponseEntity<DeploymentView> apply(@PathVariable String customerId,
                                                @RequestBody(required = false) DeploymentService.Request request) {
        TenantIds.validate(customerId);
        return ResponseEntity.accepted().body(DeploymentView.from(service.apply(customerId, request, actor())));
    }

    @DeleteMapping("/tenants/{customerId}/deployment")
    public ResponseEntity<DeploymentView> remove(@PathVariable String customerId) {
        TenantIds.validate(customerId);
        return ResponseEntity.accepted().body(DeploymentView.from(service.remove(customerId, false, actor())));
    }

    private static String actor() {
        return AuditService.currentActor();
    }

    @ExceptionHandler(DeploymentService.NotFound.class)
    ResponseEntity<String> notFound(RuntimeException e) { return text(HttpStatus.NOT_FOUND, e); }

    @ExceptionHandler(DeploymentService.Conflict.class)
    ResponseEntity<String> conflict(RuntimeException e) { return text(HttpStatus.CONFLICT, e); }

    @ExceptionHandler({DeploymentService.Invalid.class, IllegalArgumentException.class})
    ResponseEntity<String> invalid(RuntimeException e) { return text(HttpStatus.BAD_REQUEST, e); }

    @ExceptionHandler(DeploymentService.LaunchFailed.class)
    ResponseEntity<DeploymentView> launchFailed(DeploymentService.LaunchFailed e) {
        return ResponseEntity.status(HttpStatus.BAD_GATEWAY).body(DeploymentView.from(e.deployment()));
    }

    private static ResponseEntity<String> text(HttpStatus status, RuntimeException e) {
        return ResponseEntity.status(status).contentType(MediaType.TEXT_PLAIN).body(e.getMessage());
    }
}
