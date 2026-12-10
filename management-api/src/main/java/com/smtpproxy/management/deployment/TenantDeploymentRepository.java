package com.smtpproxy.management.deployment;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

import java.util.Collection;
import java.util.List;

public interface TenantDeploymentRepository extends JpaRepository<TenantDeploymentEntity, String> {

    List<TenantDeploymentEntity> findByStatusIn(Collection<DeploymentStatus> statuses);

    /** Every public port in use by any tenant, both columns. */
    @Query("select d.smtpPort from TenantDeploymentEntity d where d.customerId <> :except "
            + "union select d.submissionPort from TenantDeploymentEntity d where d.customerId <> :except")
    List<Integer> portsInUseExcept(String except);
}
