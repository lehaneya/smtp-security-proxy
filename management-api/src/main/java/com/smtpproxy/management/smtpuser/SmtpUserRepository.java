package com.smtpproxy.management.smtpuser;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface SmtpUserRepository extends JpaRepository<SmtpUserEntity, String> {
    /** Every user, for the proxy's credential list; never paged. */
    List<SmtpUserEntity> findAllByOrderByUsernameAsc();

    Page<SmtpUserEntity> findByUsernameContainingIgnoreCase(String username, Pageable pageable);
}
