package com.smtpproxy.management.policy;

import org.springframework.data.jpa.repository.JpaRepository;

/** Reads only; {@link ProxyPolicySync} writes with a JDBC upsert. */
public interface ProxyPolicySyncRepository extends JpaRepository<ProxyPolicySyncEntity, String> {
}
