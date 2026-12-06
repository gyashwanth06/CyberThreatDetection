package com.cyberthreat.repository;

import com.cyberthreat.entity.AnalysisRun;
import com.cyberthreat.entity.LogFile;
import com.cyberthreat.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface AnalysisRunRepository extends JpaRepository<AnalysisRun, Long> {
    List<AnalysisRun> findByOwnerOrderByCreatedAtDesc(User owner);

    List<AnalysisRun> findByLogFile(LogFile logFile);

    Optional<AnalysisRun> findByIdAndOwner(Long id, User owner);

    Optional<AnalysisRun> findFirstByOwnerOrderByCreatedAtDesc(User owner);
}
