package com.smtpproxy.quarantine.store;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public interface QuarantineMessageRepository extends JpaRepository<QuarantineMessageEntity, UUID>,
        JpaSpecificationExecutor<QuarantineMessageEntity> {

    List<QuarantineMessageEntity> findByStatusAndExpiresAtBefore(
            QuarantineMessageEntity.Status status, Instant cutoff);

    /**
     * Moves one message from {@code from} to {@code to} in a single conditional UPDATE.
     * Returns 1 if this caller made the change, 0 if the message was not in {@code from}
     * (another request got there first). Used to claim a message before releasing it.
     */
    @Transactional
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("update QuarantineMessageEntity m set m.status = :to where m.id = :id and m.status = :from")
    int transition(@Param("id") UUID id,
                   @Param("from") QuarantineMessageEntity.Status from,
                   @Param("to") QuarantineMessageEntity.Status to);
}
