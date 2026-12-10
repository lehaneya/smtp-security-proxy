package com.smtpproxy.management.customer;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;

public interface CustomerRepository extends JpaRepository<CustomerEntity, String>,
        JpaSpecificationExecutor<CustomerEntity> {

    /** Case-insensitive substring search on id or display name; {@code %} and {@code _} match literally. */
    Page<CustomerEntity> findByCustomerIdContainingIgnoreCaseOrDisplayNameContainingIgnoreCase(
            String customerId, String displayName, Pageable pageable);
}
