package com.smtpproxy.management.deployment;

import com.smtpproxy.management.audit.AuditEventRepository;
import com.smtpproxy.management.audit.AuditService;
import com.smtpproxy.management.customer.CustomerRepository;
import com.smtpproxy.management.deployment.ProvisioningJobs.Action;
import com.smtpproxy.management.deployment.ProvisioningProperties.Target;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.support.StaticListableBeanFactory;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.SimpleTransactionStatus;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class DeploymentServiceTest {

    @Test
    void jobNamesAreValidKubernetesNamesAndDistinctForLongSharedPrefixes() {
        String a = DeploymentService.jobName("a".repeat(50) + "_one", Action.UP, 12);
        String b = DeploymentService.jobName("a".repeat(50) + "_two", Action.UP, 12);
        assertThat(a).hasSizeLessThanOrEqualTo(63).matches("^[a-z0-9]([-a-z0-9]*[a-z0-9])?$");
        assertThat(a).isNotEqualTo(b);
        assertThat(DeploymentService.jobName("x" + "y".repeat(62), Action.DOWN, 999)).hasSizeLessThanOrEqualTo(63);
        assertThat(DeploymentService.jobName("acme_corp", Action.DOWN, 3)).matches("tp-acme-corp-[0-9a-f]{6}-down-3");
    }

    @Test
    void eksAllocatesTheLowestFreeNlbPortPair() {
        TenantDeploymentRepository repo = mock(TenantDeploymentRepository.class);
        when(repo.findById(anyString())).thenReturn(Optional.empty());
        when(repo.portsInUseExcept(anyString())).thenReturn(List.of(2500, 2501, 2503));
        when(repo.saveAndFlush(any())).thenAnswer(i -> i.getArgument(0));
        CustomerRepository customers = mock(CustomerRepository.class);
        when(customers.existsById(anyString())).thenReturn(true);
        ProvisioningJobs jobs = mock(ProvisioningJobs.class);

        DeploymentService s = service(repo, customers, jobs, eks(List.of(2504)));
        TenantDeploymentEntity d = s.apply("acme", new DeploymentService.Request(
                "mail.acme.test", "mx.acme.test", null, null, null), "operator");
        // 2500/2501 used, 2502 free but 2503 used, 2504 reserved → 2506/2507
        assertThat(d.getSmtpPort()).isEqualTo(2506);
        assertThat(d.getSubmissionPort()).isEqualTo(2507);
    }

    @Test
    void eksRunsOutOfPortsCleanly() {
        TenantDeploymentRepository repo = mock(TenantDeploymentRepository.class);
        when(repo.findById(anyString())).thenReturn(Optional.empty());
        when(repo.portsInUseExcept(anyString())).thenReturn(List.of(2500, 2502));
        CustomerRepository customers = mock(CustomerRepository.class);
        when(customers.existsById(anyString())).thenReturn(true);
        ProvisioningProperties props = new ProvisioningProperties(true, Target.EKS, "ns", null, null, null,
                null, null, null, null, null, null, null, null, null, null, null, 2500, 2, List.of());
        DeploymentService s = service(repo, customers, mock(ProvisioningJobs.class), props);
        assertThatThrownBy(() -> s.apply("acme", new DeploymentService.Request(
                "mail.acme.test", "mx.acme.test", null, null, null), "operator"))
                .isInstanceOf(DeploymentService.Conflict.class)
                .hasMessageContaining("no free NLB port pair");
    }

    @Test
    void disabledProvisioningRefusesRequests() {
        ProvisioningProperties off = new ProvisioningProperties(false, null, null, null, null, null, null,
                null, null, null, null, null, null, null, null, null, null, null, null, null);
        DeploymentService s = service(mock(TenantDeploymentRepository.class), mock(CustomerRepository.class),
                mock(ProvisioningJobs.class), off);
        assertThat(s.enabled()).isFalse();
        assertThatThrownBy(() -> s.remove("acme", true, "operator"))
                .isInstanceOf(DeploymentService.Conflict.class)
                .hasMessageContaining("provisioning is off");
    }

    private static ProvisioningProperties eks(List<Integer> reserved) {
        return new ProvisioningProperties(true, Target.EKS, "ns", null, null, null, null, null, null,
                null, null, null, null, null, null, null, null, 2500, 1000, reserved);
    }

    private static DeploymentService service(TenantDeploymentRepository repo, CustomerRepository customers,
                                             ProvisioningJobs jobs, ProvisioningProperties props) {
        ObjectProvider<ProvisioningJobs> provider =
                new StaticListableBeanFactory(Map.of("jobs", jobs)).getBeanProvider(ProvisioningJobs.class);
        PlatformTransactionManager tm = mock(PlatformTransactionManager.class);
        when(tm.getTransaction(any())).thenReturn(new SimpleTransactionStatus());
        // Storage is only touched after a teardown; null also keeps Mockito off a class (JDK 25).
        return new DeploymentService(repo, customers, null, props, provider, tm,
                new AuditService(mock(AuditEventRepository.class)));
    }
}
