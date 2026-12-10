package com.smtpproxy.management.deployment;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;

/** Wires the Kubernetes Job client and the reconciler, only when provisioning is enabled. */
@Configuration
@EnableConfigurationProperties(ProvisioningProperties.class)
public class ProvisioningConfig {

    @Configuration
    @EnableScheduling
    @ConditionalOnProperty(name = "management.provisioning.enabled", havingValue = "true")
    static class Enabled {

        @Bean
        ProvisioningJobs provisioningJobs(ProvisioningProperties props) {
            return new KubernetesProvisioningJobs(props);
        }

        @Bean
        Reconciler deploymentReconciler(DeploymentService service) {
            return new Reconciler(service);
        }
    }

    /** Polls running Jobs. With several API replicas each polls; updates are guarded by job name and row version. */
    static class Reconciler {
        private final DeploymentService service;

        Reconciler(DeploymentService service) { this.service = service; }

        @Scheduled(fixedDelayString = "${management.provisioning.poll-interval-ms:10000}",
                   initialDelayString = "${management.provisioning.poll-interval-ms:10000}")
        void run() {
            service.reconcile();
        }
    }
}
