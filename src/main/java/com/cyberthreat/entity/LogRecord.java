package com.cyberthreat.entity;

import jakarta.persistence.*;

/** One parsed line of an uploaded log file. */
@Entity
@Table(name = "log_records", indexes = @Index(name = "idx_record_file", columnList = "log_file_id"))
public class LogRecord {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "log_file_id")
    private LogFile logFile;

    private int lineNumber;
    @Column(length = 40)
    private String timestamp;
    @Column(length = 45)
    private String sourceIp;
    @Column(length = 15)
    private String protocol;
    private Double requestSize;
    private Double duration;
    private Integer destPort;
    private Integer failedLogins;
    @Column(length = 30)
    private String label;
    private boolean valid;
    @Column(length = 255)
    private String errorMessage;

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public LogFile getLogFile() { return logFile; }
    public void setLogFile(LogFile logFile) { this.logFile = logFile; }
    public int getLineNumber() { return lineNumber; }
    public void setLineNumber(int lineNumber) { this.lineNumber = lineNumber; }
    public String getTimestamp() { return timestamp; }
    public void setTimestamp(String timestamp) { this.timestamp = timestamp; }
    public String getSourceIp() { return sourceIp; }
    public void setSourceIp(String sourceIp) { this.sourceIp = sourceIp; }
    public String getProtocol() { return protocol; }
    public void setProtocol(String protocol) { this.protocol = protocol; }
    public Double getRequestSize() { return requestSize; }
    public void setRequestSize(Double requestSize) { this.requestSize = requestSize; }
    public Double getDuration() { return duration; }
    public void setDuration(Double duration) { this.duration = duration; }
    public Integer getDestPort() { return destPort; }
    public void setDestPort(Integer destPort) { this.destPort = destPort; }
    public Integer getFailedLogins() { return failedLogins; }
    public void setFailedLogins(Integer failedLogins) { this.failedLogins = failedLogins; }
    public String getLabel() { return label; }
    public void setLabel(String label) { this.label = label; }
    public boolean isValid() { return valid; }
    public void setValid(boolean valid) { this.valid = valid; }
    public String getErrorMessage() { return errorMessage; }
    public void setErrorMessage(String errorMessage) { this.errorMessage = errorMessage; }
}
