package com.cyberthreat.controller;

import com.cyberthreat.dto.EventProfile;
import com.cyberthreat.dto.ThreatAssessment;
import com.cyberthreat.repository.UserRepository;
import com.cyberthreat.service.DashboardService;
import com.cyberthreat.service.DetectionService;
import org.springframework.web.bind.annotation.*;

import java.security.Principal;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * REST API (HTTP Basic or session authentication) so that other tools (SIEM, scripts) can query the detector.
 *
 * <pre>
 * curl -u admin:admin123 -H "Content-Type: application/json" -X POST http://localhost:8080/api/predict \
 *      -d '{"ip":"203.0.113.9","protocol":"TCP","requestSize":5200,"duration":2,"destPort":80,"eventsPerMinute":45}'
 * </pre>
 */
@RestController
@RequestMapping("/api")
public class ApiController {

    private final DetectionService detection;
    private final DashboardService dashboard;
    private final UserRepository users;

    public ApiController(DetectionService detection, DashboardService dashboard, UserRepository users) {
        this.detection = detection;
        this.dashboard = dashboard;
        this.users = users;
    }

    public record PredictRequest(String ip, String protocol, Double requestSize, Double duration, Integer destPort,
                                 Integer failedLogins, Integer eventsPerMinute, Integer distinctPorts, String time) {
    }

    @PostMapping("/predict")
    public Map<String, Object> predict(@RequestBody PredictRequest r) {
        if (r.ip() == null || r.protocol() == null || r.requestSize() == null || r.duration() == null)
            throw new IllegalArgumentException("ip, protocol, requestSize and duration are required");
        EventProfile e = DetectionController.buildProfile(r.ip(), r.protocol(), r.requestSize(), r.duration(),
                r.destPort(), r.failedLogins() == null ? 0 : r.failedLogins(),
                r.eventsPerMinute() == null ? 1 : r.eventsPerMinute(),
                r.distinctPorts() == null ? 1 : r.distinctPorts(), r.time() == null ? "12:00" : r.time());
        ThreatAssessment a = detection.assessSingle(e);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ipAddress", e.getSourceIp());
        out.put("protocol", e.getProtocol());
        out.put("prediction", a.isMalicious() ? "MALICIOUS" : "NORMAL");
        out.put("attackType", a.getAttackType());
        out.put("annClass", a.getAnnClass());
        out.put("annConfidence", round(a.getAnnConfidence()));
        out.put("threatProbability", round(a.getThreatProbability()));
        out.put("threatScore", round(a.getThreatScore()));
        out.put("severity", a.getSeverity());
        out.put("evidence", a.getEvidence());
        out.put("classProbabilities", a.getClassProbabilities());
        return out;
    }

    @GetMapping("/stats")
    public DashboardService.Stats stats(Principal p) {
        DashboardService.Stats s = dashboard.stats(GlobalControllerAdvice.current(users, p));
        s.recentRuns = java.util.List.of();
        s.recentAlerts = java.util.List.of();
        return s;
    }

    @ExceptionHandler(RuntimeException.class)
    public Map<String, String> error(RuntimeException e) {
        return Map.of("error", String.valueOf(e.getMessage()));
    }

    private static double round(double v) {
        return Math.round(v * 10000) / 10000.0;
    }
}
