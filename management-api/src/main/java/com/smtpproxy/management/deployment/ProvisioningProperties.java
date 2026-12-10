package com.smtpproxy.management.deployment;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;

/**
 * Automated tenant provisioning (Phase 9b), under {@code management.provisioning}.
 *
 * @param enabled          off by default: the deployment endpoints answer 409 and customer
 *                         DELETE only removes storage, as before
 * @param target           {@code LEAN} (k3s, one namespace, host ports) or {@code EKS}
 *                         (namespace per tenant, shared NLB listeners)
 * @param namespace        where the Jobs run; blank = this pod's own namespace
 * @param image            the tenant-provisioner image
 * @param serviceAccount   the Jobs' ServiceAccount, which holds the cluster (and on EKS, AWS) rights
 * @param configMap        target settings mounted into the Job as env ({@code envFrom})
 * @param keySecret        Secret holding the provisioner key the Job uses to issue the tenant key
 * @param keySecretKey     key within {@code keySecret}
 * @param managementApiUrl how the Job reaches this API
 * @param apiServer        Kubernetes API server
 * @param tokenPath        ServiceAccount token, read on every call (it rotates)
 * @param caPath           API server CA
 * @param jobDeadlineSeconds  {@code activeDeadlineSeconds}: a stuck Job is killed and reported FAILED
 * @param jobTtlSeconds    {@code ttlSecondsAfterFinished}: how long finished Jobs and logs stay
 * @param pollIntervalMs   how often the reconciler checks running Jobs
 * @param defaultSmtpPort  public SMTP port when none is requested (LEAN)
 * @param defaultSubmissionPort public submission port when none is requested (LEAN)
 * @param portBase         EKS: first NLB port; tenant i gets base+2i and base+2i+1
 * @param maxTenants       EKS: number of port pairs available from {@code portBase}
 * @param reservedPorts    ports never handed out, e.g. the lean primary tenant's 25/587
 */
@ConfigurationProperties("management.provisioning")
public record ProvisioningProperties(
        boolean enabled,
        Target target,
        String namespace,
        String image,
        String serviceAccount,
        String configMap,
        String keySecret,
        String keySecretKey,
        String managementApiUrl,
        String apiServer,
        String tokenPath,
        String caPath,
        Integer jobDeadlineSeconds,
        Integer jobTtlSeconds,
        Long pollIntervalMs,
        Integer defaultSmtpPort,
        Integer defaultSubmissionPort,
        Integer portBase,
        Integer maxTenants,
        List<Integer> reservedPorts) {

    public enum Target { LEAN, EKS }

    public ProvisioningProperties {
        target = target == null ? Target.LEAN : target;
        image = orDefault(image, "ghcr.io/lehaneya/tenant-provisioner:latest");
        serviceAccount = orDefault(serviceAccount, "tenant-provisioner");
        configMap = orDefault(configMap, "tenant-provisioner-config");
        keySecret = orDefault(keySecret, "tenant-provisioner");
        keySecretKey = orDefault(keySecretKey, "provisioner-key");
        managementApiUrl = orDefault(managementApiUrl, "http://management-api:8080");
        apiServer = orDefault(apiServer, "https://kubernetes.default.svc");
        tokenPath = orDefault(tokenPath, "/var/run/secrets/kubernetes.io/serviceaccount/token");
        caPath = orDefault(caPath, "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt");
        jobDeadlineSeconds = jobDeadlineSeconds == null ? 1800 : jobDeadlineSeconds;
        jobTtlSeconds = jobTtlSeconds == null ? 86400 : jobTtlSeconds;
        pollIntervalMs = pollIntervalMs == null ? 10_000L : pollIntervalMs;
        defaultSmtpPort = defaultSmtpPort == null ? 25 : defaultSmtpPort;
        defaultSubmissionPort = defaultSubmissionPort == null ? 587 : defaultSubmissionPort;
        portBase = portBase == null ? 2500 : portBase;
        maxTenants = maxTenants == null ? 1000 : maxTenants;
        reservedPorts = reservedPorts == null ? List.of() : List.copyOf(reservedPorts);
    }

    private static String orDefault(String v, String d) {
        return v == null || v.isBlank() ? d : v.trim();
    }
}
