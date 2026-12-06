package com.cyberthreat.entity;

import jakarta.persistence.*;

import java.time.LocalDateTime;

/** One execution of the detection pipeline over a log file. */
@Entity
@Table(name = "analysis_runs")
public class AnalysisRun {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "log_file_id")
    private LogFile logFile;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "owner_id")
    private User owner;

    private Long modelId;
    private String modelName;
    private String fileName;

    private int totalEvents;
    private int normalCount;
    private int maliciousCount;
    private int highCount;
    private int mediumCount;
    private int lowCount;
    private int dosCount;
    private int malwareCount;
    private int phishingCount;
    private int suspiciousCount;
    private int duplicatesRemoved;
    private int alertsGenerated;
    /** Accuracy against the file's own labels, when the file is labelled (else null). */
    private Double labelAccuracy;
    private long processingMillis;

    private LocalDateTime createdAt = LocalDateTime.now();

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public LogFile getLogFile() { return logFile; }
    public void setLogFile(LogFile logFile) { this.logFile = logFile; }
    public User getOwner() { return owner; }
    public void setOwner(User owner) { this.owner = owner; }
    public Long getModelId() { return modelId; }
    public void setModelId(Long modelId) { this.modelId = modelId; }
    public String getModelName() { return modelName; }
    public void setModelName(String modelName) { this.modelName = modelName; }
    public String getFileName() { return fileName; }
    public void setFileName(String fileName) { this.fileName = fileName; }
    public int getTotalEvents() { return totalEvents; }
    public void setTotalEvents(int totalEvents) { this.totalEvents = totalEvents; }
    public int getNormalCount() { return normalCount; }
    public void setNormalCount(int normalCount) { this.normalCount = normalCount; }
    public int getMaliciousCount() { return maliciousCount; }
    public void setMaliciousCount(int maliciousCount) { this.maliciousCount = maliciousCount; }
    public int getHighCount() { return highCount; }
    public void setHighCount(int highCount) { this.highCount = highCount; }
    public int getMediumCount() { return mediumCount; }
    public void setMediumCount(int mediumCount) { this.mediumCount = mediumCount; }
    public int getLowCount() { return lowCount; }
    public void setLowCount(int lowCount) { this.lowCount = lowCount; }
    public int getDosCount() { return dosCount; }
    public void setDosCount(int dosCount) { this.dosCount = dosCount; }
    public int getMalwareCount() { return malwareCount; }
    public void setMalwareCount(int malwareCount) { this.malwareCount = malwareCount; }
    public int getPhishingCount() { return phishingCount; }
    public void setPhishingCount(int phishingCount) { this.phishingCount = phishingCount; }
    public int getSuspiciousCount() { return suspiciousCount; }
    public void setSuspiciousCount(int suspiciousCount) { this.suspiciousCount = suspiciousCount; }
    public int getDuplicatesRemoved() { return duplicatesRemoved; }
    public void setDuplicatesRemoved(int duplicatesRemoved) { this.duplicatesRemoved = duplicatesRemoved; }
    public int getAlertsGenerated() { return alertsGenerated; }
    public void setAlertsGenerated(int alertsGenerated) { this.alertsGenerated = alertsGenerated; }
    public Double getLabelAccuracy() { return labelAccuracy; }
    public void setLabelAccuracy(Double labelAccuracy) { this.labelAccuracy = labelAccuracy; }
    public long getProcessingMillis() { return processingMillis; }
    public void setProcessingMillis(long processingMillis) { this.processingMillis = processingMillis; }
    public LocalDateTime getCreatedAt() { return createdAt; }
    public void setCreatedAt(LocalDateTime createdAt) { this.createdAt = createdAt; }

    public double getMaliciousPercent() {
        return totalEvents == 0 ? 0 : 100.0 * maliciousCount / totalEvents;
    }
}
