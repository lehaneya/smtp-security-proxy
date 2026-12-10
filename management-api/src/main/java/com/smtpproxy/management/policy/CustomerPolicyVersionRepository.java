package com.smtpproxy.management.policy;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface CustomerPolicyVersionRepository extends JpaRepository<CustomerPolicyVersionEntity, Long> {

    Page<CustomerPolicyVersionEntity> findByCustomerId(String customerId, Pageable pageable);

    /**
     * The table has no unique (customer_id, version) constraint, so take the newest row should
     * a pre-8e race ever have written a version twice.
     */
    Optional<CustomerPolicyVersionEntity> findFirstByCustomerIdAndVersionOrderByIdDesc(
            String customerId, long version);

    /** The newest version with this body (a restore repeats an older version's ETag). */
    Optional<CustomerPolicyVersionEntity> findFirstByCustomerIdAndEtagOrderByVersionDesc(
            String customerId, String etag);
}
