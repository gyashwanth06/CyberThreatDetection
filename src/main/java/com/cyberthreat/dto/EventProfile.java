package com.cyberthreat.dto;

/**
 * Structured event profile built from a raw log record (Module 2).
 * Contains the attributes extracted from the log line plus behavioural aggregates
 * computed over the whole file (events per minute and distinct ports per source IP).
 */
public class EventProfile {

    private int lineNumber;
    private String timestamp;
    /** Hour of day 0-23, or -1 when the timestamp is missing. */
    private int hour = -1;
    private String minuteKey;
    private String sourceIp;
    private String protocol;
    private double requestSize;
    private double duration;
    private Integer destPort;
    private int failedLogins;
    private String label;
    private boolean privateIp;

    /** Number of events from the same source IP within the same minute. */
    private int srcEventsPerMinute = 1;
    /** Number of distinct destination ports contacted by the same source IP within the same minute. */
    private int srcDistinctPorts = 1;

    /** Comma separated list of fields whose missing value was imputed. */
    private String imputed = "";

    public int getLineNumber() { return lineNumber; }
    public void setLineNumber(int lineNumber) { this.lineNumber = lineNumber; }
    public String getTimestamp() { return timestamp; }
    public void setTimestamp(String timestamp) { this.timestamp = timestamp; }
    public int getHour() { return hour; }
    public void setHour(int hour) { this.hour = hour; }
    public String getMinuteKey() { return minuteKey; }
    public void setMinuteKey(String minuteKey) { this.minuteKey = minuteKey; }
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
    public String getLabel() { return label; }
    public void setLabel(String label) { this.label = label; }
    public boolean isPrivateIp() { return privateIp; }
    public void setPrivateIp(boolean privateIp) { this.privateIp = privateIp; }
    public int getSrcEventsPerMinute() { return srcEventsPerMinute; }
    public void setSrcEventsPerMinute(int srcEventsPerMinute) { this.srcEventsPerMinute = srcEventsPerMinute; }
    public int getSrcDistinctPorts() { return srcDistinctPorts; }
    public void setSrcDistinctPorts(int srcDistinctPorts) { this.srcDistinctPorts = srcDistinctPorts; }
    public String getImputed() { return imputed; }
    public void setImputed(String imputed) { this.imputed = imputed; }

    public void addImputed(String field) {
        imputed = imputed.isEmpty() ? field : imputed + ", " + field;
    }
}
