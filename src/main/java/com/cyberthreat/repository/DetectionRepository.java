package com.cyberthreat.repository;

import com.cyberthreat.entity.AnalysisRun;
import com.cyberthreat.entity.Detection;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

import java.util.List;

public interface DetectionRepository extends JpaRepository<Detection, Long> {
    Page<Detection> findByRun(AnalysisRun run, Pageable pageable);

    Page<Detection> findByRunAndMalicious(AnalysisRun run, boolean malicious, Pageable pageable);

    Page<Detection> findByRunAndSeverity(AnalysisRun run, String severity, Pageable pageable);

    List<Detection> findByRunOrderByLineNumber(AnalysisRun run);

    List<Detection> findTop10ByRunAndMaliciousTrueOrderByThreatScoreDesc(AnalysisRun run);

    @Query("select d.sourceIp, count(d) from Detection d where d.run = :run and d.malicious = true "
            + "group by d.sourceIp order by count(d) desc")
    List<Object[]> topAttackers(AnalysisRun run, Pageable pageable);

    @Query("select d.protocol, count(d) from Detection d where d.run = :run and d.malicious = true "
            + "group by d.protocol order by count(d) desc")
    List<Object[]> maliciousByProtocol(AnalysisRun run);

    @Modifying
    @Query("delete from Detection d where d.run = :run")
    void deleteByRun(AnalysisRun run);
}
