package com.cyberthreat.ml;

/** Output classes of the ANN (event categories). */
public enum ThreatClass {
    NORMAL("Normal", 0.0),
    DOS_DDOS("DoS/DDoS", 0.95),
    MALWARE("Malware", 1.0),
    PHISHING("Phishing", 0.85),
    SUSPICIOUS("Suspicious/Unknown", 0.7);

    private final String label;
    /** Relative impact of the attack category, used when computing the final threat score. */
    private final double impact;

    ThreatClass(String label, double impact) {
        this.label = label;
        this.impact = impact;
    }

    public String getLabel() { return label; }
    public double getImpact() { return impact; }

    public static String[] labels() {
        ThreatClass[] v = values();
        String[] r = new String[v.length];
        for (int i = 0; i < v.length; i++) r[i] = v[i].label;
        return r;
    }

    /** Parses labels written in data files (e.g. "ddos", "DoS/DDoS", "benign", "malware"). */
    public static ThreatClass fromLabel(String raw) {
        if (raw == null) return null;
        String s = raw.trim().toUpperCase().replaceAll("[^A-Z]", "");
        if (s.isEmpty()) return null;
        return switch (s) {
            case "NORMAL", "BENIGN", "SAFE", "LEGITIMATE" -> NORMAL;
            case "DOS", "DDOS", "DOSDDOS", "FLOOD" -> DOS_DDOS;
            case "MALWARE", "VIRUS", "TROJAN", "BOTNET", "RANSOMWARE" -> MALWARE;
            case "PHISHING", "SPOOFING" -> PHISHING;
            case "SUSPICIOUS", "UNKNOWN", "SUSPICIOUSUNKNOWN", "BRUTEFORCE", "SCAN", "PORTSCAN", "PROBE" -> SUSPICIOUS;
            default -> null;
        };
    }
}
