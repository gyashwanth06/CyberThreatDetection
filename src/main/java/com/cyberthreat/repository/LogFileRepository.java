package com.cyberthreat.repository;

import com.cyberthreat.entity.LogFile;
import com.cyberthreat.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface LogFileRepository extends JpaRepository<LogFile, Long> {
    List<LogFile> findByOwnerOrderByUploadedAtDesc(User owner);

    List<LogFile> findByOwnerAndLabeledTrueOrderByUploadedAtDesc(User owner);

    Optional<LogFile> findByIdAndOwner(Long id, User owner);

    long countByOwner(User owner);
}
