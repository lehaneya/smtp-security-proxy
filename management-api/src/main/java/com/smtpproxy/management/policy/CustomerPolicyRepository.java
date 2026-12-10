package com.smtpproxy.management.policy;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;

public interface CustomerPolicyRepository extends JpaRepository<CustomerPolicyEntity, String> {

    /**
     * {@code SELECT … FOR UPDATE}: held until the surrounding transaction ends, so two writers
     * can't both pass an {@code If-Match} check against the same version.
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select p from CustomerPolicyEntity p where p.customerId = :customerId")
    Optional<CustomerPolicyEntity> findForUpdate(@Param("customerId") String customerId);
}
