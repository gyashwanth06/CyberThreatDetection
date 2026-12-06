package com.cyberthreat.repository;

import com.cyberthreat.entity.Alert;
import com.cyberthreat.entity.User;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

import java.util.List;

public interface AlertRepository extends JpaRepository<Alert, Long> {
    Page<Alert> findByOwnerOrderByCreatedAtDesc(User owner, Pageable pageable);

    Page<Alert> findByOwnerAndSeverityOrderByCreatedAtDesc(User owner, String severity, Pageable pageable);

    Page<Alert> findByOwnerAndAcknowledgedFalseOrderByCreatedAtDesc(User owner, Pageable pageable);

    List<Alert> findTop5ByOwnerOrderByCreatedAtDesc(User owner);

    long countByOwnerAndAcknowledgedFalse(User owner);

    @Modifying
    @Query("update Alert a set a.acknowledged = true where a.owner = :owner")
    int acknowledgeAll(User owner);

    @Modifying
    @Query("delete from Alert a where a.runId = :runId")
    void deleteByRunId(Long runId);
}
