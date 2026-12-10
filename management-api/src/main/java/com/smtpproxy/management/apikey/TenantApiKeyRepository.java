package com.smtpproxy.management.apikey;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface TenantApiKeyRepository extends JpaRepository<TenantApiKeyEntity, UUID> {

    Optional<TenantApiKeyEntity> findByKeyHashAndRevokedAtIsNull(String keyHash);

    List<TenantApiKeyEntity> findByCustomerIdOrderByCreatedAtDesc(String customerId);

    @Transactional
    @Modifying
    @Query("delete from TenantApiKeyEntity k where k.customerId = :customerId")
    int deleteAllByCustomerId(String customerId);
}
