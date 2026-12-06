package com.cyberthreat.service;

import com.cyberthreat.entity.Alert;
import com.cyberthreat.entity.AnalysisRun;
import com.cyberthreat.entity.User;
import com.cyberthreat.repository.AlertRepository;
import com.cyberthreat.repository.AnalysisRunRepository;
import com.cyberthreat.repository.LogFileRepository;
import org.springframework.stereotype.Service;

import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Aggregates the statistics shown on the Cyber Threat Dashboard (Module 4). */
@Service
public class DashboardService {

    private final AnalysisRunRepository runs;
    private final AlertRepository alerts;
    private final LogFileRepository files;

    public DashboardService(AnalysisRunRepository runs, AlertRepository alerts, LogFileRepository files) {
        this.runs = runs;
        this.alerts = alerts;
        this.files = files;
    }

    public static class Stats {
        public long totalEvents, normal, malicious, high, medium, low, dos, malware, phishing, suspicious;
        public long files, analyses, openAlerts;
        public List<String> historyLabels = new ArrayList<>();
        public List<Integer> historyMalicious = new ArrayList<>();
        public List<Integer> historyNormal = new ArrayList<>();
        public List<AnalysisRun> recentRuns = new ArrayList<>();
        public List<Alert> recentAlerts = new ArrayList<>();

        public long getTotalEvents() { return totalEvents; }
        public long getNormal() { return normal; }
        public long getMalicious() { return malicious; }
        public long getHigh() { return high; }
        public long getMedium() { return medium; }
        public long getLow() { return low; }
        public long getDos() { return dos; }
        public long getMalware() { return malware; }
        public long getPhishing() { return phishing; }
        public long getSuspicious() { return suspicious; }
        public long getFiles() { return files; }
        public long getAnalyses() { return analyses; }
        public long getOpenAlerts() { return openAlerts; }
        public List<String> getHistoryLabels() { return historyLabels; }
        public List<Integer> getHistoryMalicious() { return historyMalicious; }
        public List<Integer> getHistoryNormal() { return historyNormal; }
        public List<AnalysisRun> getRecentRuns() { return recentRuns; }
        public List<Alert> getRecentAlerts() { return recentAlerts; }

        public double getMaliciousPercent() {
            return totalEvents == 0 ? 0 : 100.0 * malicious / totalEvents;
        }
    }

    public Stats stats(User user) {
        Stats s = new Stats();
        List<AnalysisRun> all = runs.findByOwnerOrderByCreatedAtDesc(user);
        for (AnalysisRun r : all) {
            s.totalEvents += r.getTotalEvents();
            s.normal += r.getNormalCount();
            s.malicious += r.getMaliciousCount();
            s.high += r.getHighCount();
            s.medium += r.getMediumCount();
            s.low += r.getLowCount();
            s.dos += r.getDosCount();
            s.malware += r.getMalwareCount();
            s.phishing += r.getPhishingCount();
            s.suspicious += r.getSuspiciousCount();
        }
        s.analyses = all.size();
        s.files = files.countByOwner(user);
        s.openAlerts = alerts.countByOwnerAndAcknowledgedFalse(user);
        s.recentRuns = all.subList(0, Math.min(5, all.size()));
        s.recentAlerts = alerts.findTop5ByOwnerOrderByCreatedAtDesc(user);

        List<AnalysisRun> hist = new ArrayList<>(all.subList(0, Math.min(12, all.size())));
        Collections.reverse(hist);
        DateTimeFormatter f = DateTimeFormatter.ofPattern("dd MMM HH:mm");
        for (AnalysisRun r : hist) {
            s.historyLabels.add("#" + r.getId() + " " + r.getCreatedAt().format(f));
            s.historyMalicious.add(r.getMaliciousCount());
            s.historyNormal.add(r.getNormalCount());
        }
        return s;
    }
}
