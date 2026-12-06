package com.cyberthreat.entity;

import jakarta.persistence.*;

/** Prediction result for a single event profile (Modules 3 and 4). */
@Entity
@Table(name = "detections", indexes = @Index(name = "idx_detection_run", columnList = "run_id"))
public class Detection {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "run_id")
    private AnalysisRun run;

    private int lineNumber;
    @Column(length = 40)
    private String timestamp;
    @Column(length = 45)
    private String sourceIp;
    @Column(length = 15)
    private String protocol;
    private double requestSize;
    private double duration;
    private Integer destPort;
    private int failedLogins;

    /** Class predicted by the ANN. */
    @Column(length = 30)
    private String annClass;
    /** Final class after Bayesian analysis. */
    @Column(length = 30)
    private String attackType;
    private double annConfidence;
    private double threatProbability;
    private double threatScore;
    @Column(length = 10)
    private String severity;
    private boolean malicious;
    @Column(length = 255)
    private String evidence;
    @Column(length = 30)
    private String actualLabel;

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public AnalysisRun getRun() { return run; }
    public void setRun(AnalysisRun run) { this.run = run; }
    public int getLineNumber() { return lineNumber; }
    public void setLineNumber(int lineNumber) { this.lineNumber = lineNumber; }
    public String getTimestamp() { return timestamp; }
    public void setTimestamp(String timestamp) { this.timestamp = timestamp; }
    public String getSourceIp() { return sourceIp; }
    public void setSourceIp(String sourceIp) { this.sourceIp = sourceIp; }
    public String getProtocol() { return protocol; }
    public void setProtocol(String protocol) { this.protocol = protocol; }
    public double getRequestSize() { return requestSize; }
    public void setRequestSize(double requestSize) { this.requestSize = requestSize; }
    public double getDuration() { return duration; }
    public void setDuration(double duration) { this.duration = duration; }
    public Integer getDestPort() { return destPort; }
    public void setDestPort(Integer destPort) { this.destPort = destPort; }
    public int getFailedLogins() { return failedLogins; }
    public void setFailedLogins(int failedLogins) { this.failedLogins = failedLogins; }
    public String getAnnClass() { return annClass; }
    public void setAnnClass(String annClass) { this.annClass = annClass; }
    public String getAttackType() { return attackType; }
    public void setAttackType(String attackType) { this.attackType = attackType; }
    public double getAnnConfidence() { return annConfidence; }
    public void setAnnConfidence(double annConfidence) { this.annConfidence = annConfidence; }
    public double getThreatProbability() { return threatProbability; }
    public void setThreatProbability(double threatProbability) { this.threatProbability = threatProbability; }
    public double getThreatScore() { return threatScore; }
    public void setThreatScore(double threatScore) { this.threatScore = threatScore; }
    public String getSeverity() { return severity; }
    public void setSeverity(String severity) { this.severity = severity; }
    public boolean isMalicious() { return malicious; }
    public void setMalicious(boolean malicious) { this.malicious = malicious; }
    public String getEvidence() { return evidence; }
    public void setEvidence(String evidence) { this.evidence = evidence; }
    public String getActualLabel() { return actualLabel; }
    public void setActualLabel(String actualLabel) { this.actualLabel = actualLabel; }
}
