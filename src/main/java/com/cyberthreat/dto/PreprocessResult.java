package com.cyberthreat.dto;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Output of the event profiling and preprocessing pipeline (Module 2). */
public class PreprocessResult {

    private int recordsRead;
    private int invalidSkipped;
    private int duplicatesRemoved;
    private int missingValuesImputed;
    private double medianRequestSize;
    private double medianDuration;
    private List<EventProfile> profiles = new ArrayList<>();
    private Map<String, Integer> protocolCounts = new LinkedHashMap<>();
    private Map<String, Integer> missingByField = new LinkedHashMap<>();

    public int getRecordsRead() { return recordsRead; }
    public void setRecordsRead(int recordsRead) { this.recordsRead = recordsRead; }
    public int getInvalidSkipped() { return invalidSkipped; }
    public void setInvalidSkipped(int invalidSkipped) { this.invalidSkipped = invalidSkipped; }
    public int getDuplicatesRemoved() { return duplicatesRemoved; }
    public void setDuplicatesRemoved(int duplicatesRemoved) { this.duplicatesRemoved = duplicatesRemoved; }
    public int getMissingValuesImputed() { return missingValuesImputed; }
    public void setMissingValuesImputed(int missingValuesImputed) { this.missingValuesImputed = missingValuesImputed; }
    public double getMedianRequestSize() { return medianRequestSize; }
    public void setMedianRequestSize(double medianRequestSize) { this.medianRequestSize = medianRequestSize; }
    public double getMedianDuration() { return medianDuration; }
    public void setMedianDuration(double medianDuration) { this.medianDuration = medianDuration; }
    public List<EventProfile> getProfiles() { return profiles; }
    public void setProfiles(List<EventProfile> profiles) { this.profiles = profiles; }
    public Map<String, Integer> getProtocolCounts() { return protocolCounts; }
    public void setProtocolCounts(Map<String, Integer> protocolCounts) { this.protocolCounts = protocolCounts; }
    public Map<String, Integer> getMissingByField() { return missingByField; }
    public void setMissingByField(Map<String, Integer> missingByField) { this.missingByField = missingByField; }
}
