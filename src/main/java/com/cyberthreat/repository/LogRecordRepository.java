package com.cyberthreat.repository;

import com.cyberthreat.entity.LogFile;
import com.cyberthreat.entity.LogRecord;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

import java.util.List;

public interface LogRecordRepository extends JpaRepository<LogRecord, Long> {
    Page<LogRecord> findByLogFile(LogFile logFile, Pageable pageable);

    Page<LogRecord> findByLogFileAndValid(LogFile logFile, boolean valid, Pageable pageable);

    List<LogRecord> findByLogFileOrderByLineNumber(LogFile logFile);

    @Modifying
    @Query("delete from LogRecord r where r.logFile = :file")
    void deleteByLogFile(LogFile file);
}
