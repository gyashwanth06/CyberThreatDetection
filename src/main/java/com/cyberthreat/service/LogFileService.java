package com.cyberthreat.service;

import com.cyberthreat.entity.AnalysisRun;
import com.cyberthreat.entity.LogFile;
import com.cyberthreat.entity.LogRecord;
import com.cyberthreat.entity.User;
import com.cyberthreat.repository.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.UUID;

/** Module 1 - User &amp; Log File Management: upload, validation, storage, listing and deletion. */
@Service
public class LogFileService {

    private final LogFileRepository files;
    private final LogRecordRepository records;
    private final AnalysisRunRepository runs;
    private final DetectionRepository detections;
    private final AlertRepository alerts;
    private final LogParser parser;
    private final Path uploadDir;
    private final int maxRecords;

    public LogFileService(LogFileRepository files, LogRecordRepository records, AnalysisRunRepository runs,
                          DetectionRepository detections, AlertRepository alerts, LogParser parser,
                          @Value("${app.upload.dir}") String uploadDir,
                          @Value("${app.upload.max-records}") int maxRecords) throws IOException {
        this.files = files;
        this.records = records;
        this.runs = runs;
        this.detections = detections;
        this.alerts = alerts;
        this.parser = parser;
        this.uploadDir = Paths.get(uploadDir).toAbsolutePath();
        this.maxRecords = maxRecords;
        Files.createDirectories(this.uploadDir);
    }

    /** Result shown after an upload ("File Uploaded Successfully, Total Records: 500 ..."). */
    public record UploadSummary(LogFile file, String delimiter, List<String> columns) {
    }

    @Transactional
    public UploadSummary upload(MultipartFile multipart, User owner) throws IOException {
        if (multipart == null || multipart.isEmpty()) throw new IllegalArgumentException("Please choose a file to upload");
        String name = multipart.getOriginalFilename() == null ? "log.csv" : Paths.get(multipart.getOriginalFilename())
                .getFileName().toString();
        return store(name, multipart.getBytes(), owner);
    }

    @Transactional
    public UploadSummary store(String name, byte[] content, User owner) throws IOException {
        String ext = name.contains(".") ? name.substring(name.lastIndexOf('.') + 1).toLowerCase() : "";
        if (!ext.equals("csv") && !ext.equals("txt"))
            throw new IllegalArgumentException("Only .csv or .txt log files are accepted (got '" + name + "')");
        if (content.length == 0) throw new IllegalArgumentException("The uploaded file is empty");

        LogParser.ParseResult parsed = parser.parse(new ByteArrayInputStream(content), name, maxRecords);
        if (parsed.total == 0) throw new IllegalArgumentException("No log records found in the file");
        if (parsed.valid == 0)
            throw new IllegalArgumentException("File validation failed: none of the " + parsed.total
                    + " records is valid. Expected columns: timestamp, ip, protocol, request_size, duration");

        String stored = UUID.randomUUID() + "." + ext;
        Files.write(uploadDir.resolve(stored), content);

        LogFile f = new LogFile();
        f.setOriginalName(name.length() > 200 ? name.substring(0, 200) : name);
        f.setStoredName(stored);
        f.setFileType(ext.toUpperCase());
        f.setSizeBytes(content.length);
        f.setTotalRecords(parsed.total);
        f.setValidRecords(parsed.valid);
        f.setInvalidRecords(parsed.invalid);
        f.setLabeled(parsed.labeled);
        f.setOwner(owner);
        f = files.save(f);
        for (LogRecord r : parsed.records) r.setLogFile(f);
        records.saveAll(parsed.records);
        return new UploadSummary(f, parsed.delimiterName, parsed.columns);
    }

    public List<LogFile> list(User owner) {
        return files.findByOwnerOrderByUploadedAtDesc(owner);
    }

    public List<LogFile> labeledFiles(User owner) {
        return files.findByOwnerAndLabeledTrueOrderByUploadedAtDesc(owner);
    }

    public LogFile get(Long id, User owner) {
        return files.findByIdAndOwner(id, owner).orElseThrow(() -> new IllegalArgumentException("Log file not found"));
    }

    public Page<LogRecord> records(LogFile f, String filter, int page, int size) {
        PageRequest pr = PageRequest.of(Math.max(0, page), size, Sort.by("lineNumber"));
        return switch (filter == null ? "all" : filter) {
            case "valid" -> records.findByLogFileAndValid(f, true, pr);
            case "invalid" -> records.findByLogFileAndValid(f, false, pr);
            default -> records.findByLogFile(f, pr);
        };
    }

    public List<LogRecord> allRecords(LogFile f) {
        return records.findByLogFileOrderByLineNumber(f);
    }

    public Path path(LogFile f) {
        return uploadDir.resolve(f.getStoredName());
    }

    @Transactional
    public void delete(Long id, User owner) throws IOException {
        LogFile f = get(id, owner);
        for (AnalysisRun run : runs.findByLogFile(f)) {
            detections.deleteByRun(run);
            alerts.deleteByRunId(run.getId());
            runs.delete(run);
        }
        records.deleteByLogFile(f);
        files.delete(f);
        Files.deleteIfExists(uploadDir.resolve(f.getStoredName()));
    }
}
