package com.cyberthreat.dto;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Final result of ANN prediction + Bayesian analysis for one event. */
public class ThreatAssessment {

    private EventProfile profile;
    private String annClass;
    private double annConfidence;
    /** P(class) for every output neuron, keyed by class label. */
    private Map<String, Double> classProbabilities;
    /** Prior threat belief from the ANN = 1 - P(Normal). */
    private double annThreatProbability;
    /** Posterior threat probability after Bayesian inference. */
    private double threatProbability;
    private double threatScore;
    private boolean malicious;
    private String attackType;
    private String severity;
    private List<String> evidence = new ArrayList<>();

    public EventProfile getProfile() { return profile; }
    public void setProfile(EventProfile profile) { this.profile = profile; }
    public String getAnnClass() { return annClass; }
    public void setAnnClass(String annClass) { this.annClass = annClass; }
    public double getAnnConfidence() { return annConfidence; }
    public void setAnnConfidence(double annConfidence) { this.annConfidence = annConfidence; }
    public Map<String, Double> getClassProbabilities() { return classProbabilities; }
    public void setClassProbabilities(Map<String, Double> classProbabilities) { this.classProbabilities = classProbabilities; }
    public double getAnnThreatProbability() { return annThreatProbability; }
    public void setAnnThreatProbability(double annThreatProbability) { this.annThreatProbability = annThreatProbability; }
    public double getThreatProbability() { return threatProbability; }
    public void setThreatProbability(double threatProbability) { this.threatProbability = threatProbability; }
    public double getThreatScore() { return threatScore; }
    public void setThreatScore(double threatScore) { this.threatScore = threatScore; }
    public boolean isMalicious() { return malicious; }
    public void setMalicious(boolean malicious) { this.malicious = malicious; }
    public String getAttackType() { return attackType; }
    public void setAttackType(String attackType) { this.attackType = attackType; }
    public String getSeverity() { return severity; }
    public void setSeverity(String severity) { this.severity = severity; }
    public List<String> getEvidence() { return evidence; }
    public void setEvidence(List<String> evidence) { this.evidence = evidence; }
}
