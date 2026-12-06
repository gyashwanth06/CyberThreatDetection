package com.cyberthreat.service;

import com.cyberthreat.dto.EventProfile;
import com.cyberthreat.dto.PreprocessResult;
import com.cyberthreat.dto.ThreatAssessment;
import com.cyberthreat.entity.*;
import com.cyberthreat.ml.ThreatClass;
import com.cyberthreat.ml.ThreatModel;
import com.cyberthreat.repository.AlertRepository;
import com.cyberthreat.repository.AnalysisRunRepository;
import com.cyberthreat.repository.DetectionRepository;
import com.cyberthreat.repository.LogFileRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.*;

/**
 * Runs the complete pipeline on an uploaded file:
 * <pre>Raw logs -> Event profiling -> Preprocessing -> ANN -> Bayesian inference -> Threat score -> Alert</pre>
 */
@Service
public class DetectionService {

    private final LogFileService logFiles;
    private final LogFileRepository fileRepo;
    private final EventProfileService profiler;
    private final ModelService models;
    private final AnalysisRunRepository runs;
    private final DetectionRepository detections;
    private final AlertRepository alerts;

    public DetectionService(LogFileService logFiles, LogFileRepository fileRepo, EventProfileService profiler,
                            ModelService models, AnalysisRunRepository runs, DetectionRepository detections,
                            AlertRepository alerts) {
        this.logFiles = logFiles;
        this.fileRepo = fileRepo;
        this.profiler = profiler;
        this.models = models;
        this.runs = runs;
        this.detections = detections;
        this.alerts = alerts;
    }

    @Transactional
    public AnalysisRun analyze(Long fileId, User owner) {
        long t0 = System.currentTimeMillis();
        LogFile file = logFiles.get(fileId, owner);
        ThreatModel model = models.loadActive();
        TrainedModel tm = models.activeModel().orElseThrow();
        PreprocessResult pre = profiler.buildProfiles(logFiles.allRecords(file));

        AnalysisRun run = new AnalysisRun();
        run.setLogFile(file);
        run.setOwner(owner);
        run.setFileName(file.getOriginalName());
        run.setModelId(tm.getId());
        run.setModelName(tm.getName());
        run.setDuplicatesRemoved(pre.getDuplicatesRemoved());
        run = runs.save(run);

        List<Detection> list = new ArrayList<>();
        int labeled = 0, correct = 0;
        // alerts are grouped per (source IP, attack type, severity) to avoid alert flooding
        Map<String, Alert> grouped = new LinkedHashMap<>();
        Map<String, Integer> groupCount = new HashMap<>();
        for (EventProfile p : pre.getProfiles()) {
            ThreatAssessment a = models.assess(p, model);
            Detection d = toDetection(a, run);
            list.add(d);

            run.setTotalEvents(run.getTotalEvents() + 1);
            if (a.isMalicious()) {
                run.setMaliciousCount(run.getMaliciousCount() + 1);
                switch (a.getSeverity()) {
                    case "HIGH" -> run.setHighCount(run.getHighCount() + 1);
                    case "MEDIUM" -> run.setMediumCount(run.getMediumCount() + 1);
                    default -> run.setLowCount(run.getLowCount() + 1);
                }
                ThreatClass type = byLabel(a.getAttackType());
                switch (type) {
                    case DOS_DDOS -> run.setDosCount(run.getDosCount() + 1);
                    case MALWARE -> run.setMalwareCount(run.getMalwareCount() + 1);
                    case PHISHING -> run.setPhishingCount(run.getPhishingCount() + 1);
                    default -> run.setSuspiciousCount(run.getSuspiciousCount() + 1);
                }
                if (!a.getSeverity().equals("LOW")) {
                    String key = p.getSourceIp() + "|" + a.getAttackType() + "|" + a.getSeverity();
                    groupCount.merge(key, 1, Integer::sum);
                    Alert existing = grouped.get(key);
                    if (existing == null || existing.getThreatProbability() < a.getThreatProbability()) {
                        grouped.put(key, newAlert(a, run, owner));
                    }
                }
            } else {
                run.setNormalCount(run.getNormalCount() + 1);
            }
            ThreatClass actual = ThreatClass.fromLabel(p.getLabel());
            if (actual != null) {
                labeled++;
                boolean actualMalicious = actual != ThreatClass.NORMAL;
                if (actualMalicious == a.isMalicious()
                        && (!actualMalicious || actual.getLabel().equals(a.getAttackType()))) correct++;
            }
        }
        detections.saveAll(list);
        for (Map.Entry<String, Alert> e : grouped.entrySet()) {
            int n = groupCount.get(e.getKey());
            Alert al = e.getValue();
            if (n > 1) al.setMessage(al.getMessage() + " (" + n + " related events)");
        }
        alerts.saveAll(grouped.values());
        run.setAlertsGenerated(grouped.size());
        if (labeled > 0) run.setLabelAccuracy((double) correct / labeled);
        run.setProcessingMillis(System.currentTimeMillis() - t0);
        file.setAnalysisCount(file.getAnalysisCount() + 1);
        fileRepo.save(file);
        return runs.save(run);
    }

    /** Assess a single event entered manually on the "Live Threat Check" screen. */
    public ThreatAssessment assessSingle(EventProfile p) {
        return models.assess(p, models.loadActive());
    }

    private Detection toDetection(ThreatAssessment a, AnalysisRun run) {
        EventProfile p = a.getProfile();
        Detection d = new Detection();
        d.setRun(run);
        d.setLineNumber(p.getLineNumber());
        d.setTimestamp(p.getTimestamp());
        d.setSourceIp(p.getSourceIp());
        d.setProtocol(p.getProtocol());
        d.setRequestSize(p.getRequestSize());
        d.setDuration(p.getDuration());
        d.setDestPort(p.getDestPort());
        d.setFailedLogins(p.getFailedLogins());
        d.setAnnClass(a.getAnnClass());
        d.setAnnConfidence(a.getAnnConfidence());
        d.setThreatProbability(a.getThreatProbability());
        d.setThreatScore(a.getThreatScore());
        d.setAttackType(a.getAttackType());
        d.setSeverity(a.getSeverity());
        d.setMalicious(a.isMalicious());
        String ev = String.join(", ", a.getEvidence());
        d.setEvidence(ev.length() > 250 ? ev.substring(0, 250) : ev);
        ThreatClass actual = ThreatClass.fromLabel(p.getLabel());
        d.setActualLabel(actual == null ? null : actual.getLabel());
        return d;
    }

    private Alert newAlert(ThreatAssessment a, AnalysisRun run, User owner) {
        EventProfile p = a.getProfile();
        Alert al = new Alert();
        al.setOwner(owner);
        al.setRunId(run.getId());
        al.setFileName(run.getFileName());
        al.setLineNumber(p.getLineNumber());
        al.setSourceIp(p.getSourceIp());
        al.setAttackType(a.getAttackType());
        al.setSeverity(a.getSeverity());
        al.setThreatProbability(a.getThreatProbability());
        String msg = String.format("%s activity detected from %s (%s, %.0f bytes, %.0f ms%s) - threat probability %.1f%%",
                a.getAttackType(), p.getSourceIp(), p.getProtocol(), p.getRequestSize(), p.getDuration(),
                p.getDestPort() == null ? "" : ", port " + p.getDestPort(), a.getThreatProbability() * 100);
        al.setMessage(msg.length() > 450 ? msg.substring(0, 450) : msg);
        return al;
    }

    private static ThreatClass byLabel(String label) {
        for (ThreatClass c : ThreatClass.values()) if (c.getLabel().equals(label)) return c;
        return ThreatClass.SUSPICIOUS;
    }

    // ------------------------------------------------------------------ queries

    public List<AnalysisRun> runs(User owner) {
        return runs.findByOwnerOrderByCreatedAtDesc(owner);
    }

    public AnalysisRun run(Long id, User owner) {
        return runs.findByIdAndOwner(id, owner).orElseThrow(() -> new IllegalArgumentException("Analysis not found"));
    }

    public Page<Detection> detections(AnalysisRun run, String filter, int page, int size) {
        PageRequest pr = PageRequest.of(Math.max(0, page), size, Sort.by("lineNumber"));
        return switch (filter == null ? "all" : filter) {
            case "malicious" -> detections.findByRunAndMalicious(run, true, pr);
            case "normal" -> detections.findByRunAndMalicious(run, false, pr);
            case "HIGH", "MEDIUM", "LOW" -> detections.findByRunAndSeverity(run, filter, pr);
            default -> detections.findByRun(run, pr);
        };
    }

    public List<Detection> allDetections(AnalysisRun run) {
        return detections.findByRunOrderByLineNumber(run);
    }

    public List<Detection> topThreats(AnalysisRun run) {
        return detections.findTop10ByRunAndMaliciousTrueOrderByThreatScoreDesc(run);
    }

    public List<Object[]> topAttackers(AnalysisRun run) {
        return detections.topAttackers(run, PageRequest.of(0, 8));
    }

    public List<Object[]> maliciousByProtocol(AnalysisRun run) {
        return detections.maliciousByProtocol(run);
    }

    @Transactional
    public void deleteRun(Long id, User owner) {
        AnalysisRun run = run(id, owner);
        detections.deleteByRun(run);
        alerts.deleteByRunId(run.getId());
        runs.delete(run);
    }
}
