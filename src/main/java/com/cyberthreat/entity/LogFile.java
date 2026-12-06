package com.cyberthreat.entity;

import jakarta.persistence.*;

import java.time.LocalDateTime;

/** An uploaded network / security log file (Module 1). */
@Entity
@Table(name = "log_files")
public class LogFile {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private String originalName;

    @Column(nullable = false)
    private String storedName;

    @Column(length = 10)
    private String fileType;

    private long sizeBytes;
    private int totalRecords;
    private int validRecords;
    private int invalidRecords;
    /** True when the file contains a "label" column usable for ANN training. */
    private boolean labeled;
    private int analysisCount;

    private LocalDateTime uploadedAt = LocalDateTime.now();

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "owner_id")
    private User owner;

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public String getOriginalName() { return originalName; }
    public void setOriginalName(String originalName) { this.originalName = originalName; }
    public String getStoredName() { return storedName; }
    public void setStoredName(String storedName) { this.storedName = storedName; }
    public String getFileType() { return fileType; }
    public void setFileType(String fileType) { this.fileType = fileType; }
    public long getSizeBytes() { return sizeBytes; }
    public void setSizeBytes(long sizeBytes) { this.sizeBytes = sizeBytes; }
    public int getTotalRecords() { return totalRecords; }
    public void setTotalRecords(int totalRecords) { this.totalRecords = totalRecords; }
    public int getValidRecords() { return validRecords; }
    public void setValidRecords(int validRecords) { this.validRecords = validRecords; }
    public int getInvalidRecords() { return invalidRecords; }
    public void setInvalidRecords(int invalidRecords) { this.invalidRecords = invalidRecords; }
    public boolean isLabeled() { return labeled; }
    public void setLabeled(boolean labeled) { this.labeled = labeled; }
    public int getAnalysisCount() { return analysisCount; }
    public void setAnalysisCount(int analysisCount) { this.analysisCount = analysisCount; }
    public LocalDateTime getUploadedAt() { return uploadedAt; }
    public void setUploadedAt(LocalDateTime uploadedAt) { this.uploadedAt = uploadedAt; }
    public User getOwner() { return owner; }
    public void setOwner(User owner) { this.owner = owner; }

    public String getSizeLabel() {
        if (sizeBytes < 1024) return sizeBytes + " B";
        if (sizeBytes < 1024 * 1024) return String.format("%.1f KB", sizeBytes / 1024.0);
        return String.format("%.2f MB", sizeBytes / (1024.0 * 1024));
    }
}
