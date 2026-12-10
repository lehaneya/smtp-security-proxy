package com.smtpproxy.management.deployment;

import com.smtpproxy.common.tenant.TenantIds;
import com.smtpproxy.management.audit.AuditAction;
import com.smtpproxy.management.audit.AuditService;
import com.smtpproxy.management.customer.CustomerRepository;
import com.smtpproxy.management.deployment.ProvisioningJobs.Action;
import com.smtpproxy.management.deployment.ProvisioningJobs.JobRequest;
import com.smtpproxy.management.deployment.ProvisioningJobs.JobState;
import com.smtpproxy.management.deployment.ProvisioningProperties.Target;
import com.smtpproxy.management.multitenancy.TenantProvisioningService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.orm.ObjectOptimisticLockingFailureException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * A customer's smtp-proxy deployment (Phase 9b): records what was asked for, starts the
 * tenant-provisioner Job that does it, and turns the Job's outcome into a status.
 *
 * <p>Only one Job runs per tenant at a time; a request while one runs gets {@link Conflict}.
 * Jobs run once ({@code backoffLimit: 0}); a failed attempt is retried by repeating the request,
 * and every step of the Job is idempotent.
 */
@Service
public class DeploymentService {

    private static final Logger log = LoggerFactory.getLogger(DeploymentService.class);

    /** A DNS hostname: lowercase labels, at least one dot, alphabetic TLD. */
    static final Pattern HOSTNAME = Pattern.compile(
            "^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$");
    static final Pattern IPV4 = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$");

    public record Request(String hostname, String relayHost, Integer relayPort,
                          Integer smtpPort, Integer submissionPort) {}

    public static class NotFound extends RuntimeException {
        NotFound(String m) { super(m); }
    }
    public static class Conflict extends RuntimeException {
        Conflict(String m) { super(m); }
    }
    public static class Invalid extends RuntimeException {
        Invalid(String m) { super(m); }
    }
    /** The Job could not be created; the row is left FAILED/REMOVE_FAILED with the reason. */
    public static class LaunchFailed extends RuntimeException {
        final TenantDeploymentEntity deployment;
        LaunchFailed(String m, TenantDeploymentEntity d) { super(m); this.deployment = d; }
        public TenantDeploymentEntity deployment() { return deployment; }
    }

    private final TenantDeploymentRepository repo;
    private final CustomerRepository customers;
    private final TenantProvisioningService storage;
    private final ProvisioningProperties props;
    private final ObjectProvider<ProvisioningJobs> jobsProvider;
    private final TransactionTemplate tx;
    private final AuditService audit;

    public DeploymentService(TenantDeploymentRepository repo, CustomerRepository customers,
                             TenantProvisioningService storage, ProvisioningProperties props,
                             ObjectProvider<ProvisioningJobs> jobsProvider,
                             PlatformTransactionManager txManager, AuditService audit) {
        this.audit = audit;
        this.repo = repo;
        this.customers = customers;
        this.storage = storage;
        this.props = props;
        this.jobsProvider = jobsProvider;
        this.tx = new TransactionTemplate(txManager);
    }

    public boolean enabled() {
        return props.enabled() && jobsProvider.getIfAvailable() != null;
    }

    public Optional<TenantDeploymentEntity> find(String customerId) {
        return repo.findById(customerId);
    }

    public List<TenantDeploymentEntity> list() {
        return repo.findAll();
    }

    /** Creates or updates the deployment and starts a provision Job. */
    public TenantDeploymentEntity apply(String customerId, Request req, String actor) {
        ProvisioningJobs jobs = requireEnabled();
        if (!customers.existsById(customerId)) throw new NotFound("no customer " + customerId);
        if (req == null) throw new Invalid("request body required");

        TenantDeploymentEntity d;
        try {
            d = tx.execute(s -> {
                TenantDeploymentEntity e = repo.findById(customerId)
                        .orElseGet(() -> new TenantDeploymentEntity(customerId, Instant.now()));
                if (e.getStatus() != null && e.getStatus().inProgress()) {
                    throw new Conflict("a " + e.getStatus() + " job is still running for " + customerId);
                }
                fill(e, req);
                TenantDeploymentEntity begun = begin(e, Action.UP, false, actor);
                audit.recordAs(actor, customerId, AuditAction.DEPLOYMENT_APPLY, begun.getHostname(),
                        AuditService.details("hostname", begun.getHostname(), "relayHost", begun.getRelayHost(),
                                "relayPort", begun.getRelayPort(), "smtpPort", begun.getSmtpPort(),
                                "submissionPort", begun.getSubmissionPort(), "attempt", begun.getAttempt()));
                return begun;
            });
        } catch (DataIntegrityViolationException | ObjectOptimisticLockingFailureException e) {
            throw new Conflict("concurrent change to " + customerId + "'s deployment or its ports; retry");
        }
        return launch(jobs, d, Action.UP);
    }

    /**
     * Starts a teardown Job. With {@code deleteCustomer}, a successful teardown also removes the
     * tenant's storage, keys and customer row (customer DELETE).
     */
    public TenantDeploymentEntity remove(String customerId, boolean deleteCustomer, String actor) {
        ProvisioningJobs jobs = requireEnabled();
        TenantDeploymentEntity d;
        try {
            d = tx.execute(s -> {
                TenantDeploymentEntity e = repo.findById(customerId)
                        .orElseThrow(() -> new NotFound("no deployment for " + customerId));
                if (e.getStatus().inProgress()) {
                    throw new Conflict("a " + e.getStatus() + " job is still running for " + customerId);
                }
                TenantDeploymentEntity begun = begin(e, Action.DOWN, deleteCustomer, actor);
                audit.recordAs(actor, customerId,
                        deleteCustomer ? AuditAction.CUSTOMER_DELETE_REQUESTED : AuditAction.DEPLOYMENT_REMOVE,
                        begun.getHostname(), AuditService.details("attempt", begun.getAttempt()));
                return begun;
            });
        } catch (ObjectOptimisticLockingFailureException e) {
            throw new Conflict("concurrent change to " + customerId + "'s deployment; retry");
        }
        return launch(jobs, d, Action.DOWN);
    }

    /** Checks every running Job once and records the outcomes. Called on a schedule. */
    public void reconcile() {
        ProvisioningJobs jobs = jobsProvider.getIfAvailable();
        if (!props.enabled() || jobs == null) return;
        for (TenantDeploymentEntity d : repo.findByStatusIn(List.of(DeploymentStatus.PENDING, DeploymentStatus.REMOVING))) {
            try {
                JobState state = jobs.state(d.getJobName());
                switch (state.phase()) {
                    case RUNNING -> { }
                    case SUCCEEDED -> succeeded(d, state.message());
                    case FAILED -> failed(d, state.message() != null ? state.message() : "job failed");
                    case NOT_FOUND -> failed(d, "job " + d.getJobName() + " no longer exists");
                }
            } catch (RuntimeException e) {
                log.warn("reconcile customer={} job={}: {}", d.getCustomerId(), d.getJobName(), e.getMessage());
            }
        }
    }

    private void succeeded(TenantDeploymentEntity seen, String message) {
        if (seen.getStatus() == DeploymentStatus.PENDING) {
            update(seen, e -> {
                e.setStatus(DeploymentStatus.READY);
                e.setMessage(message);
            }, AuditAction.DEPLOYMENT_READY);
            log.info("deployment READY customer={} job={}", seen.getCustomerId(), seen.getJobName());
            return;
        }
        // REMOVING: the proxy is gone.
        String customerId = seen.getCustomerId();
        if (seen.isDeleteCustomer()) {
            try {
                storage.deprovision(customerId);
            } catch (RuntimeException ex) {
                update(seen, e -> {
                    e.setStatus(DeploymentStatus.REMOVE_FAILED);
                    e.setMessage("proxy removed, but storage cleanup failed: " + ex.getMessage()
                            + " (DELETE the customer again to retry)");
                }, AuditAction.DEPLOYMENT_REMOVE_FAILED);
                return;
            }
        }
        tx.executeWithoutResult(s -> {
            TenantDeploymentEntity e = repo.findById(customerId).orElse(null);
            if (e == null || !e.getJobName().equals(seen.getJobName())) return;
            repo.delete(e);
            repo.flush();
            audit.recordAs(AuditService.SYSTEM, customerId, AuditAction.DEPLOYMENT_REMOVED, e.getHostname(),
                    AuditService.details("job", e.getJobName(), "customerDeleted", seen.isDeleteCustomer()));
            if (seen.isDeleteCustomer()) {
                customers.deleteById(customerId);
                audit.recordAs(AuditService.SYSTEM, customerId, AuditAction.CUSTOMER_DELETE, null,
                        AuditService.details("requestedBy", e.getRequestedBy()));
            }
        });
        log.info("deployment removed customer={} customerDeleted={}", customerId, seen.isDeleteCustomer());
    }

    private void failed(TenantDeploymentEntity seen, String message) {
        update(seen, e -> {
            e.setStatus(e.getStatus() == DeploymentStatus.PENDING
                    ? DeploymentStatus.FAILED : DeploymentStatus.REMOVE_FAILED);
            e.setMessage(message);
        }, seen.getStatus() == DeploymentStatus.PENDING
                ? AuditAction.DEPLOYMENT_FAILED : AuditAction.DEPLOYMENT_REMOVE_FAILED);
        log.warn("deployment job failed customer={} job={}: {}", seen.getCustomerId(), seen.getJobName(), message);
    }

    /**
     * Applies {@code change} only if the row still belongs to the job that was checked, and
     * records the outcome as {@code action} by {@link AuditService#SYSTEM} in the same transaction.
     */
    private void update(TenantDeploymentEntity seen, java.util.function.Consumer<TenantDeploymentEntity> change,
                        AuditAction action) {
        tx.executeWithoutResult(s -> repo.findById(seen.getCustomerId())
                .filter(e -> e.getJobName().equals(seen.getJobName()) && e.getStatus().inProgress())
                .ifPresent(e -> {
                    change.accept(e);
                    e.setUpdatedAt(Instant.now());
                    audit.recordAs(AuditService.SYSTEM, e.getCustomerId(), action, e.getHostname(),
                            AuditService.details("job", e.getJobName(), "attempt", e.getAttempt(),
                                    "message", abbreviate(e.getMessage())));
                }));
    }

    /** Job messages carry a log tail; the audit entry keeps the start of it. */
    private static String abbreviate(String s) {
        return s == null || s.length() <= 500 ? s : s.substring(0, 500) + "…";
    }

    private TenantDeploymentEntity begin(TenantDeploymentEntity e, Action action, boolean deleteCustomer, String actor) {
        int attempt = e.getAttempt() + 1;
        e.setAttempt(attempt);
        e.setJobName(jobName(e.getCustomerId(), action, attempt));
        e.setStatus(action == Action.UP ? DeploymentStatus.PENDING : DeploymentStatus.REMOVING);
        e.setDeleteCustomer(deleteCustomer);
        e.setMessage(null);
        e.setRequestedBy(actor);
        e.setUpdatedAt(Instant.now());
        return repo.saveAndFlush(e);
    }

    private TenantDeploymentEntity launch(ProvisioningJobs jobs, TenantDeploymentEntity d, Action action) {
        try {
            jobs.start(new JobRequest(d.getJobName(), action, d.getCustomerId(), env(d)));
            log.info("started {} job={} customer={} by={}", action, d.getJobName(), d.getCustomerId(), d.getRequestedBy());
            return d;
        } catch (RuntimeException ex) {
            String msg = "could not start job: " + ex.getMessage();
            failed(d, msg);
            throw new LaunchFailed(msg, repo.findById(d.getCustomerId()).orElse(d));
        }
    }

    private Map<String, String> env(TenantDeploymentEntity d) {
        Map<String, String> env = new LinkedHashMap<>();
        env.put("PROVISIONING_TARGET", props.target().name().toLowerCase(Locale.ROOT));
        env.put("CUSTOMER_ID", d.getCustomerId());
        env.put("CUSTOMER_SLUG", slug(d.getCustomerId()));
        env.put("MAIL_HOSTNAME", d.getHostname());
        env.put("RELAY_HOST", d.getRelayHost());
        env.put("RELAY_PORT", Integer.toString(d.getRelayPort()));
        env.put("SMTP_PORT", Integer.toString(d.getSmtpPort()));
        env.put("SUBMISSION_PORT", Integer.toString(d.getSubmissionPort()));
        env.put("MANAGEMENT_API_URL", props.managementApiUrl());
        return env;
    }

    private void fill(TenantDeploymentEntity e, Request req) {
        String hostname = lower(req.hostname());
        if (hostname == null || !HOSTNAME.matcher(hostname).matches()) {
            throw new Invalid("hostname must be a DNS name such as mail.example.com");
        }
        String relay = lower(req.relayHost());
        if (relay == null || !(HOSTNAME.matcher(relay).matches() || IPV4.matcher(relay).matches())) {
            throw new Invalid("relayHost must be a DNS name or IPv4 address");
        }
        int relayPort = req.relayPort() == null ? 25 : req.relayPort();
        checkPort("relayPort", relayPort);

        Set<Integer> taken = new HashSet<>(repo.portsInUseExcept(e.getCustomerId()));
        taken.addAll(props.reservedPorts());
        int[] ports = ports(e, req, taken);
        e.setHostname(hostname);
        e.setRelayHost(relay);
        e.setRelayPort(relayPort);
        e.setSmtpPort(ports[0]);
        e.setSubmissionPort(ports[1]);
    }

    /** Requested ports, else the current ones, else the target's default or next free pair. */
    private int[] ports(TenantDeploymentEntity e, Request req, Set<Integer> taken) {
        boolean existing = e.getStatus() != null;
        Integer smtp = req.smtpPort() != null ? req.smtpPort() : existing ? e.getSmtpPort() : null;
        Integer sub = req.submissionPort() != null ? req.submissionPort() : existing ? e.getSubmissionPort() : null;
        if ((smtp == null) != (sub == null)) {
            throw new Invalid("give both smtpPort and submissionPort, or neither");
        }
        if (smtp == null) {
            if (props.target() == Target.EKS) return nextFreePair(taken);
            smtp = props.defaultSmtpPort();
            sub = props.defaultSubmissionPort();
        }
        checkPort("smtpPort", smtp);
        checkPort("submissionPort", sub);
        if (smtp.equals(sub)) throw new Invalid("smtpPort and submissionPort must differ");
        for (int p : new int[] {smtp, sub}) {
            if (taken.contains(p)) {
                throw new Conflict("port " + p + " is reserved or used by another tenant; choose another");
            }
        }
        return new int[] {smtp, sub};
    }

    private int[] nextFreePair(Set<Integer> taken) {
        for (int i = 0; i < props.maxTenants(); i++) {
            int smtp = props.portBase() + 2 * i;
            if (!taken.contains(smtp) && !taken.contains(smtp + 1) && smtp + 1 <= 65535) {
                return new int[] {smtp, smtp + 1};
            }
        }
        throw new Conflict("no free NLB port pair left from " + props.portBase());
    }

    private static void checkPort(String name, int p) {
        if (p < 1 || p > 65535) throw new Invalid(name + " must be 1-65535");
    }

    private ProvisioningJobs requireEnabled() {
        ProvisioningJobs jobs = jobsProvider.getIfAvailable();
        if (!props.enabled() || jobs == null) {
            throw new Conflict("automated provisioning is off (management.provisioning.enabled=false); "
                    + "use the deploy scripts");
        }
        return jobs;
    }

    /** Kubernetes names can't hold "_", which customer ids can. */
    public static String slug(String customerId) {
        return customerId.replace('_', '-');
    }

    /**
     * {@code tp-<slug>-<hash>-<up|down>-<attempt>}, at most 63 characters. The slug is cut to 40;
     * the hash of the full id keeps two long ids with the same prefix apart.
     */
    static String jobName(String customerId, Action action, int attempt) {
        TenantIds.validate(customerId);
        String s = slug(customerId);
        if (s.length() > 40) s = s.substring(0, 40).replaceAll("-+$", "");
        return "tp-" + s + "-" + shortHash(customerId) + "-" + action.name().toLowerCase(Locale.ROOT) + "-" + attempt;
    }

    private static String shortHash(String s) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(d, 0, 3);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String lower(String s) {
        return s == null ? null : s.strip().toLowerCase(Locale.ROOT);
    }
}
